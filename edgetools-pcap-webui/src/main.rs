//! Portable offline single-binary Windows WebUI workbench for EdgeTools PCAP/PCAPNG forensics.
//! Zero external crates: links `edgetools-pcap-ctf-rs` in-process and embeds `webui/index.html`.

use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use edgetools_pcap_ctf_rs::engine::{
    analyze_file, build_stream_json, build_triage_json, export_web_bundle, CtfAnalysis,
};
use edgetools_pcap_ctf_rs::json::{parse_json, JsonValue};
use edgetools_pcap_ctf_rs::request::{ActionKind, ActionRequest, Direction, StreamView};
use edgetools_pcap_ctf_rs::sandbox::is_valid_flat_filename;

const APP_VERSION: &str = "1.0.0";
const DEFAULT_PORT_START: u16 = 18765;
const DEFAULT_PORT_TRIES: u16 = 11;
const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
const EMBEDDED_HTML: &str = include_str!("../../webui/index.html");

static GLOBAL_SESSION_DIR: OnceLock<PathBuf> = OnceLock::new();
static HANDLE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct Config {
    preferred_port: Option<u16>,
    no_open: bool,
    dev_html: Option<PathBuf>,
    samples_dir: Option<PathBuf>,
}

struct CaptureHandle {
    file_path: PathBuf,
    file_name: String,
    display_name: String,
    out_dir: PathBuf,
    up_dir: Option<PathBuf>,
    analysis: Option<Arc<CtfAnalysis>>,
}

struct AppState {
    port: u16,
    session_dir: PathBuf,
    dev_html: Option<PathBuf>,
    samples_dir: Option<PathBuf>,
    handles: Mutex<HashMap<String, CaptureHandle>>,
    shutdown: AtomicBool,
}

struct SessionGuard {
    dir: PathBuf,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    const CTRL_C_EVENT: u32 = 0;
    const CTRL_BREAK_EVENT: u32 = 1;
    const CTRL_CLOSE_EVENT: u32 = 2;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn SetConsoleOutputCP(cp: u32) -> i32;
        fn SetConsoleTitleW(title: *const u16) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn init_console() {
        unsafe {
            let _ = SetConsoleOutputCP(65001);
            let title = to_wide("EdgeTools 流量分析工作台");
            let _ = SetConsoleTitleW(title.as_ptr());
        }
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                false
            } else {
                let _ = CloseHandle(h);
                true
            }
        }
    }

    unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> i32 {
        if matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
            if let Some(dir) = super::GLOBAL_SESSION_DIR.get() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        0
    }

    pub fn install_ctrl_handler() {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
    }

    pub fn show_error_dialog(title: &str, body: &str) {
        let wt = to_wide(title);
        let wb = to_wide(body);
        unsafe {
            let _ = MessageBoxW(std::ptr::null_mut(), wb.as_ptr(), wt.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }

    pub fn open_browser(url: &str) {
        let _ = Command::new("cmd.exe")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

#[cfg(not(windows))]
mod win {
    pub fn init_console() {}
    pub fn is_pid_alive(_pid: u32) -> bool {
        false
    }
    pub fn install_ctrl_handler() {}
    pub fn show_error_dialog(_title: &str, _body: &str) {}
    pub fn open_browser(_url: &str) {}
}

fn temp_base_dir() -> PathBuf {
    env::temp_dir().join("edgetools-pcap-webui")
}

fn error_log_path() -> PathBuf {
    temp_base_dir().join("last_error.log")
}

fn write_error_log(context: &str, msg: &str) {
    let base = temp_base_dir();
    let _ = fs::create_dir_all(&base);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = OpenOptions::new().create(true).write(true).truncate(true).open(error_log_path()) {
        let _ = writeln!(f, "[{}] EdgeTools PCAP Workbench v{}\nContext: {}\n{}\n", ts, APP_VERSION, context, msg);
    }
}

fn gc_stale_sessions(base: &Path, my_pid: u32) {
    let Ok(rd) = fs::read_dir(base) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(pid_str) = name_str.strip_prefix("run_") {
            if let Ok(pid) = pid_str.parse::<u32>() {
                if pid != my_pid && !win::is_pid_alive(pid) {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
    }
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        preferred_port: None,
        no_open: false,
        dev_html: None,
        samples_dir: None,
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "EdgeTools 流量分析工作台 v{}\n\n\
                     用法: edgetools-pcap-webui.exe [选项]\n\n\
                     选项:\n\
                     \x20 --port <端口>          指定首选监听端口（不可用时自动切换空闲端口，默认 18765）\n\
                     \x20 --no-open              启动后不自动打开浏览器（无头/测试模式）\n\
                     \x20 --dev-html <路径>      开发模式：每次请求从磁盘读取 index.html\n\
                     \x20 --samples-dir <目录>   可选：加载开发自测样本目录\n\
                     \x20 -V, --version          显示版本号\n\
                     \x20 -h, --help             显示帮助",
                    APP_VERSION
                );
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("edgetools-pcap-webui {}", APP_VERSION);
                std::process::exit(0);
            }
            "--no-open" => cfg.no_open = true,
            "--port" => {
                i += 1;
                let raw = args.get(i).ok_or("--port 需要提供一个端口号 (1-65535)")?;
                let p = raw.parse::<u16>().map_err(|_| format!("无效端口号: {}", raw))?;
                if p == 0 {
                    cfg.preferred_port = None;
                } else {
                    cfg.preferred_port = Some(p);
                }
            }
            "--dev-html" => {
                i += 1;
                let raw = args.get(i).ok_or("--dev-html 需要提供一个 HTML 文件路径")?;
                cfg.dev_html = Some(PathBuf::from(raw));
            }
            "--samples-dir" => {
                i += 1;
                let raw = args.get(i).ok_or("--samples-dir 需要提供一个目录路径")?;
                cfg.samples_dir = Some(PathBuf::from(raw));
            }
            other => return Err(format!("未知参数: {}（使用 --help 查看说明）", other)),
        }
        i += 1;
    }
    Ok(cfg)
}

fn is_retryable_bind_err(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied)
}

fn bind_preferred_port(preferred: Option<u16>) -> io::Result<(TcpListener, u16, bool)> {
    let candidates: Vec<u16> = match preferred {
        Some(p) => vec![p],
        None => (DEFAULT_PORT_START..DEFAULT_PORT_START + DEFAULT_PORT_TRIES).collect(),
    };
    for (idx, p) in candidates.iter().enumerate() {
        match TcpListener::bind(("127.0.0.1", *p)) {
            Ok(l) => {
                let port = l.local_addr()?.port();
                return Ok((l, port, idx > 0));
            }
            Err(e) if is_retryable_bind_err(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    // Fallback to OS-assigned guaranteed ephemeral port (handles Hyper-V/WSL excluded ranges).
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    let port = l.local_addr()?.port();
    Ok((l, port, true))
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn split_path_query(target: &str) -> (&str, HashMap<String, String>) {
    let (path, qstr) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut map = HashMap::new();
    for pair in qstr.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(percent_decode(k), percent_decode(v));
    }
    (path, map)
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    h == format!("127.0.0.1:{}", port)
        || h == format!("localhost:{}", port)
        || h == "127.0.0.1"
        || h == "localhost"
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == format!("http://127.0.0.1:{}", port) || o == format!("http://localhost:{}", port)
}

fn is_valid_stream_id(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("tcp:").or_else(|| s.strip_prefix("udp:")) {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn sanitize_disk_name(raw_name: &str, suffix_id: u64) -> (String, String) {
    let base_only = raw_name
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("upload.pcap");
    let display_name: String = if base_only.is_empty() {
        "upload.pcap".to_string()
    } else {
        base_only.chars().take(128).collect()
    };

    let ext = match display_name.rsplit_once('.') {
        Some((_, e)) if !e.is_empty() && e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!(".{}", e.to_ascii_lowercase())
        }
        _ => ".pcap".to_string(),
    };
    let stem = match display_name.rsplit_once('.') {
        Some((st, _)) if !st.is_empty() => st,
        _ => display_name.as_str(),
    };
    let mut ascii = String::new();
    let mut prev_dot = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            ascii.push(ch);
            prev_dot = false;
        } else if ch == '.' {
            if !prev_dot {
                ascii.push('.');
                prev_dot = true;
            }
        } else {
            ascii.push('_');
            prev_dot = false;
        }
    }
    let trimmed = ascii.trim_matches(|c| c == '_' || c == '.' || c == '-');
    let clipped: String = trimmed.chars().take(64).collect();
    let clean = if clipped.is_empty() {
        format!("cap_{:x}{}", suffix_id, ext)
    } else {
        format!("{}{}", clipped, ext)
    };
    (display_name, clean)
}

fn next_handle_id() -> String {
    let seq = HANDLE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", ts & 0xFFFF_FFFF_FFFF, seq)
}

fn friendly_engine_error(code: &str, msg: &str) -> String {
    match code {
        "FILE_NOT_FOUND" => format!("找不到抓包文件：{}", msg),
        "FILE_TOO_LARGE" => format!("文件超过 64 MB 大小限制：{}", msg),
        "UNSUPPORTED_FORMAT" => format!("不支持的抓包格式（仅支持 .pcap / .pcapng / .cap）：{}", msg),
        "CORRUPT_CAPTURE" => format!("抓包文件已损坏或格式无效：{}", msg),
        "TRUNCATED_CAPTURE" => format!("抓包文件截断不完整：{}", msg),
        "INVALID_INPUT" => format!("输入参数无效：{}", msg),
        _ => format!("分析失败 [{}]：{}", code, msg),
    }
}

fn guess_content_type(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "svg" => "image/svg+xml; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "class" => "application/java-vm",
        "ser" => "application/x-java-serialized-object",
        _ => "application/octet-stream",
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8], extra_headers: &[(&str, &str)]) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status,
        status_reason(status),
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: u16, val: &JsonValue) {
    let body = val.to_compact_string();
    write_response(stream, status, "application/json; charset=utf-8", body.as_bytes(), &[]);
}

fn send_error(stream: &mut TcpStream, status: u16, msg: &str) {
    send_json(stream, status, &JsonValue::obj(vec![
        ("ok", JsonValue::Bool(false)),
        ("error", JsonValue::str_val(msg)),
    ]));
}

fn read_chunked_body<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(|_| (400, "读取请求体失败"))? == 0 {
            return Err((400, "分块请求体未完整结束"));
        }
        let size_str = line.trim().split(';').next().unwrap_or("");
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| (400, "分块长度格式无效"))?;
        if chunk_len == 0 {
            // Consume trailing CRLF
            line.clear();
            let _ = reader.read_line(&mut line);
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err((413, "上传文件超过 64 MB 大小限制"));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).map_err(|_| (400, "分块数据读取不完整"))?;
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn list_samples(samples_dir: Option<&Path>) -> Vec<JsonValue> {
    let Some(dir) = samples_dir else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items: Vec<(String, u64)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_ascii_lowercase();
        let is_cap = lower.ends_with(".pcap") || lower.ends_with(".pcapng") || lower.ends_with(".cap");
        if is_cap && is_valid_flat_filename(&name) {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    items.push((name, meta.len()));
                }
            }
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    items
        .into_iter()
        .map(|(name, size)| {
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(name)),
                ("sizeBytes", JsonValue::Uint(size)),
            ])
        })
        .collect()
}

fn run_capture_analysis(
    state: &AppState,
    handle_id: &str,
    key: &str,
    flag_prefix: &str,
    invert_y: bool,
) -> Result<JsonValue, (u16, String)> {
    let (file_path, file_name, display_name, out_dir) = {
        let map = state.handles.lock().unwrap();
        let h = map
            .get(handle_id)
            .ok_or_else(|| (404, "未找到对应的抓包会话，可能已被清理。".to_string()))?;
        (h.file_path.clone(), h.file_name.clone(), h.display_name.clone(), h.out_dir.clone())
    };

    let t0 = Instant::now();
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir).map_err(|e| (500, format!("创建临时输出目录失败：{}", e)))?;

    let mut req = ActionRequest::default();
    req.action = ActionKind::Triage;
    req.input_file = Some(file_path.to_string_lossy().to_string());
    req.emit_progress = false;
    req.invert_y = invert_y;
    if !key.trim().is_empty() {
        req.key = Some(key.trim().to_string());
    }
    if !flag_prefix.trim().is_empty() {
        req.flag_pattern = Some(flag_prefix.trim().to_string());
    }

    let analysis = analyze_file(&req).map_err(|(code, msg)| (400, friendly_engine_error(code, &msg)))?;
    let (bundle, _saved) =
        export_web_bundle(&analysis, &req, &out_dir).map_err(|e| (500, format!("导出分析结果失败：{}", e)))?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    let mut exported_files = Vec::new();
    let mut mouse_svg_files = Vec::new();
    if let Ok(rd) = fs::read_dir(&out_dir) {
        let mut list: Vec<(String, u64)> = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name != "web_bundle.json" && is_valid_flat_filename(&name) {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        list.push((name, meta.len()));
                    }
                }
            }
        }
        list.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, size) in list {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("mouse_") && lower.ends_with(".svg") {
                mouse_svg_files.push(JsonValue::str_val(name.clone()));
            }
            exported_files.push(JsonValue::obj(vec![
                ("name", JsonValue::str_val(name)),
                ("sizeBytes", JsonValue::Uint(size)),
            ]));
        }
    }

    let triage_compact = build_triage_json(&analysis);
    let ai_raw = triage_compact.to_compact_string();
    let ai_bytes = ai_raw.len() as u64;

    let packets_total = bundle
        .get("packetsTotal")
        .and_then(|v| v.as_u64())
        .or_else(|| {
            bundle
                .get("triage")
                .and_then(|t| t.get("file"))
                .and_then(|f| f.get("packetCount"))
                .and_then(|v| v.as_u64())
        })
        .unwrap_or(0);

    let streams_val = bundle
        .get("streams")
        .cloned()
        .or_else(|| bundle.get("triage").and_then(|t| t.get("topStreams")).cloned())
        .unwrap_or_else(|| JsonValue::Array(Vec::new()));

    let analysis_arc = Arc::new(analysis);
    {
        let mut map = state.handles.lock().unwrap();
        if let Some(h) = map.get_mut(handle_id) {
            h.analysis = Some(Arc::clone(&analysis_arc));
        }
    }

    Ok(JsonValue::obj(vec![
        ("handleId", JsonValue::str_val(handle_id)),
        ("ok", JsonValue::Bool(true)),
        ("elapsedMs", JsonValue::Uint(elapsed_ms)),
        ("fileName", JsonValue::str_val(&display_name)),
        ("displayName", JsonValue::str_val(&display_name)),
        ("diskName", JsonValue::str_val(&file_name)),
        ("triage", bundle.get("triage").cloned().unwrap_or(JsonValue::Null)),
        ("hunt", bundle.get("hunt").cloned().unwrap_or(JsonValue::Null)),
        ("decode", bundle.get("decode").cloned().unwrap_or(JsonValue::Null)),
        ("carve", bundle.get("carve").cloned().unwrap_or(JsonValue::Null)),
        ("forensics", bundle.get("forensics").cloned().unwrap_or(JsonValue::Null)),
        ("packets", bundle.get("packets").cloned().unwrap_or_else(|| JsonValue::Array(Vec::new()))),
        ("packetsTotal", JsonValue::Uint(packets_total)),
        ("streams", streams_val),
        ("exportedFiles", JsonValue::Array(exported_files)),
        ("mouseSvgFiles", JsonValue::Array(mouse_svg_files)),
        (
            "aiTriage",
            JsonValue::obj(vec![
                ("exitCode", JsonValue::Int(0)),
                ("byteLength", JsonValue::Uint(ai_bytes)),
                ("raw", JsonValue::str_val(ai_raw)),
                ("parsed", triage_compact),
            ]),
        ),
    ]))
}

fn handle_connection(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);

    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    // Request line
    let mut req_line = String::new();
    match reader.read_line(&mut req_line) {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }
    let req_line = req_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = req_line.split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_ascii_uppercase(),
        None => return,
    };
    let target = match parts.next() {
        Some(t) => t.to_string(),
        None => return,
    };

    // Headers
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_bytes = req_line.len();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                header_bytes += n;
                if header_bytes > MAX_HEADER_BYTES {
                    send_error(&mut stream, 400, "请求头过大");
                    return;
                }
            }
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    // Localhost Host / Origin protection against DNS Rebinding & CSRF
    let host = headers.get("host").map(|s| s.as_str()).unwrap_or("");
    if !is_allowed_host(host, state.port) {
        send_error(&mut stream, 403, "拒绝非本机 Host 请求");
        return;
    }
    if matches!(method.as_str(), "POST" | "DELETE") {
        if let Some(origin) = headers.get("origin") {
            if !is_allowed_origin(origin, state.port) {
                send_error(&mut stream, 403, "拒绝跨站写请求");
                return;
            }
        }
    }

    let (path, query) = split_path_query(&target);
    let max_body = if path == "/api/upload" {
        MAX_UPLOAD_BYTES
    } else {
        MAX_JSON_BODY_BYTES
    };

    // Read body if present
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        if headers
            .get("expect")
            .is_some_and(|v| v.to_ascii_lowercase().contains("100-continue"))
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        match read_chunked_body(&mut reader, max_body) {
            Ok(b) => b,
            Err((code, msg)) => {
                send_error(&mut stream, code, msg);
                return;
            }
        }
    } else if let Some(cl_str) = headers.get("content-length") {
        let cl: usize = match cl_str.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                send_error(&mut stream, 400, "无效的 Content-Length");
                return;
            }
        };
        if cl > max_body {
            let msg = if path == "/api/upload" {
                "上传文件超过 64 MB 大小限制"
            } else {
                "请求体超过允许大小限制"
            };
            send_error(&mut stream, 413, msg);
            return;
        }
        if cl > 0
            && headers
                .get("expect")
                .is_some_and(|v| v.to_ascii_lowercase().contains("100-continue"))
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
        let mut buf = vec![0u8; cl];
        if cl > 0 && reader.read_exact(&mut buf).is_err() {
            send_error(&mut stream, 400, "请求体读取不完整");
            return;
        }
        buf
    } else {
        Vec::new()
    };

    // Route dispatch
    match (method.as_str(), path) {
        ("GET", "/") => {
            let html = match state.dev_html {
                Some(ref p) => match fs::read(p) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        send_error(&mut stream, 500, &format!("读取开发模式 HTML 失败：{}", e));
                        return;
                    }
                },
                None => EMBEDDED_HTML.as_bytes().to_vec(),
            };
            write_response(&mut stream, 200, "text/html; charset=utf-8", &html, &[]);
        }

        ("GET", "/api/health") => {
            send_json(
                &mut stream,
                200,
                &JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("version", JsonValue::str_val(APP_VERSION)),
                    ("port", JsonValue::Uint(state.port as u64)),
                    ("mode", JsonValue::str_val("portable-rust")),
                ]),
            );
        }

        ("GET", "/api/samples") => {
            send_json(
                &mut stream,
                200,
                &JsonValue::obj(vec![
                    ("ctfReady", JsonValue::Bool(true)),
                    ("aiReady", JsonValue::Bool(true)),
                    ("samples", JsonValue::Array(list_samples(state.samples_dir.as_deref()))),
                ]),
            );
        }

        ("POST", "/api/upload") => {
            if body.is_empty() {
                send_error(&mut stream, 400, "上传文件为空");
                return;
            }
            let raw_name = query.get("name").map(|s| s.as_str()).unwrap_or("upload.pcap");
            let id = next_handle_id();
            let (display_name, clean_name) = sanitize_disk_name(raw_name, HANDLE_SEQ.load(Ordering::Relaxed));
            let up_dir = state.session_dir.join(format!("up_{}", id));
            let out_dir = state.session_dir.join(format!("out_{}", id));
            if let Err(e) = fs::create_dir_all(&up_dir).and_then(|_| fs::create_dir_all(&out_dir)) {
                send_error(&mut stream, 500, &format!("创建临时会话目录失败：{}", e));
                return;
            }
            let file_path = up_dir.join(&clean_name);
            if let Err(e) = fs::write(&file_path, &body) {
                let _ = fs::remove_dir_all(&up_dir);
                let _ = fs::remove_dir_all(&out_dir);
                send_error(&mut stream, 500, &format!("保存上传文件失败：{}", e));
                return;
            }
            {
                let mut map = state.handles.lock().unwrap();
                map.insert(
                    id.clone(),
                    CaptureHandle {
                        file_path,
                        file_name: clean_name,
                        display_name,
                        out_dir,
                        up_dir: Some(up_dir),
                        analysis: None,
                    },
                );
            }
            let key = query.get("key").map(|s| s.as_str()).unwrap_or("");
            let flag_prefix = query.get("flagPrefix").map(|s| s.as_str()).unwrap_or("");
            let invert_y = query.get("invertY").map(|s| s == "1").unwrap_or(false);
            match run_capture_analysis(&state, &id, key, flag_prefix, invert_y) {
                Ok(val) => send_json(&mut stream, 200, &val),
                Err((code, msg)) => send_error(&mut stream, code, &msg),
            }
        }

        ("POST", "/api/analyze") => {
            let text = String::from_utf8_lossy(&body);
            let parsed = match parse_json(if text.trim().is_empty() { "{}" } else { &text }) {
                Ok(v) => v,
                Err(e) => {
                    send_error(&mut stream, 400, &format!("请求 JSON 无效：{}", e));
                    return;
                }
            };
            let handle_id_opt = parsed.get("handleId").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
            let sample_opt = parsed.get("sample").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
            let target_id = if let Some(hid) = handle_id_opt {
                if state.handles.lock().unwrap().contains_key(hid) {
                    Some(hid.to_string())
                } else {
                    None
                }
            } else if let Some(sname) = sample_opt {
                if let Some(ref sdir) = state.samples_dir {
                    if is_valid_flat_filename(sname) {
                        let sp = sdir.join(sname);
                        if sp.is_file() {
                            let id = next_handle_id();
                            let out_dir = state.session_dir.join(format!("out_{}", id));
                            let _ = fs::create_dir_all(&out_dir);
                            state.handles.lock().unwrap().insert(
                                id.clone(),
                                CaptureHandle {
                                    file_path: sp,
                                    file_name: sname.to_string(),
                                    display_name: sname.to_string(),
                                    out_dir,
                                    up_dir: None,
                                    analysis: None,
                                },
                            );
                            Some(id)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let Some(hid) = target_id else {
                send_error(&mut stream, 404, "未找到对应的抓包会话或样本");
                return;
            };
            let key = parsed.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let flag_prefix = parsed.get("flagPrefix").and_then(|v| v.as_str()).unwrap_or("");
            let invert_y = parsed.get("invertY").and_then(|v| v.as_bool()).unwrap_or(false);
            match run_capture_analysis(&state, &hid, key, flag_prefix, invert_y) {
                Ok(val) => send_json(&mut stream, 200, &val),
                Err((code, msg)) => send_error(&mut stream, code, &msg),
            }
        }

        ("POST", "/api/stream") => {
            let text = String::from_utf8_lossy(&body);
            let parsed = match parse_json(&text) {
                Ok(v) => v,
                Err(e) => {
                    send_error(&mut stream, 400, &format!("请求 JSON 无效：{}", e));
                    return;
                }
            };
            let hid = parsed.get("handleId").and_then(|v| v.as_str()).unwrap_or("");
            let stream_id = parsed.get("streamId").and_then(|v| v.as_str()).unwrap_or("tcp:0");
            if !is_valid_stream_id(stream_id) {
                send_error(&mut stream, 400, "无效的 streamId");
                return;
            }
            let cached = {
                let map = state.handles.lock().unwrap();
                map.get(hid).and_then(|h| h.analysis.clone())
            };
            let Some(analysis) = cached else {
                send_error(&mut stream, 404, "未找到对应的抓包会话缓存");
                return;
            };
            let mut req = ActionRequest::default();
            req.action = ActionKind::Stream;
            req.stream_id = Some(stream_id.to_string());
            req.view = match parsed.get("view").and_then(|v| v.as_str()).unwrap_or("utf8") {
                "http" => StreamView::Http,
                "hex" => StreamView::Hex,
                "raw_b64" => StreamView::RawB64,
                _ => StreamView::Utf8,
            };
            req.direction = match parsed.get("direction").and_then(|v| v.as_str()).unwrap_or("both") {
                "c2s" => Direction::C2s,
                "s2c" => Direction::S2c,
                _ => Direction::Both,
            };
            req.offset = parsed.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            req.length = (parsed.get("length").and_then(|v| v.as_u64()).unwrap_or(4096) as usize).clamp(16, 4096);
            match build_stream_json(&analysis, &req) {
                Ok(res) => send_json(
                    &mut stream,
                    200,
                    &JsonValue::obj(vec![("ok", JsonValue::Bool(true)), ("result", res)]),
                ),
                Err(e) => send_error(&mut stream, 400, &e),
            }
        }

        ("DELETE", "/api/handle") => {
            if let Some(hid) = query.get("handleId") {
                let removed = state.handles.lock().unwrap().remove(hid);
                if let Some(h) = removed {
                    let _ = fs::remove_dir_all(&h.out_dir);
                    if let Some(up) = h.up_dir {
                        let _ = fs::remove_dir_all(&up);
                    }
                }
            }
            send_json(&mut stream, 200, &JsonValue::obj(vec![("ok", JsonValue::Bool(true))]));
        }

        ("GET", "/api/artifact") => {
            let hid = query.get("handleId").map(|s| s.as_str()).unwrap_or("");
            let name = query.get("name").map(|s| s.as_str()).unwrap_or("");
            let inline = query.get("inline").map(|s| s == "1").unwrap_or(false);
            if !is_valid_flat_filename(name) {
                send_error(&mut stream, 400, "无效的产物文件名");
                return;
            }
            let out_dir = {
                let map = state.handles.lock().unwrap();
                map.get(hid).map(|h| h.out_dir.clone())
            };
            let Some(od) = out_dir else {
                send_error(&mut stream, 404, "未找到对应的抓包会话");
                return;
            };
            let fp = od.join(name);
            if !fp.is_file() {
                send_error(&mut stream, 404, "未找到对应的导出产物");
                return;
            }
            match fs::read(&fp) {
                Ok(data) => {
                    let disp = format!("attachment; filename=\"{}\"", name);
                    if inline {
                        write_response(&mut stream, 200, guess_content_type(name), &data, &[]);
                    } else {
                        write_response(
                            &mut stream,
                            200,
                            guess_content_type(name),
                            &data,
                            &[("Content-Disposition", &disp)],
                        );
                    }
                }
                Err(e) => send_error(&mut stream, 500, &format!("读取产物失败：{}", e)),
            }
        }

        ("POST", "/api/shutdown") => {
            state.shutdown.store(true, Ordering::SeqCst);
            send_json(&mut stream, 200, &JsonValue::obj(vec![("ok", JsonValue::Bool(true))]));
            // Unblock listener.accept()
            let _ = TcpStream::connect(("127.0.0.1", state.port));
        }

        _ => {
            send_error(&mut stream, 404, "接口不存在");
        }
    }
}

fn run(cfg: &Config) -> Result<(), String> {
    let base = temp_base_dir();
    fs::create_dir_all(&base)
        .map_err(|e| format!("无法创建临时目录 {}: {}", base.display(), e))?;
    gc_stale_sessions(&base, std::process::id());

    let session_dir = base.join(format!("run_{}", std::process::id()));
    let _ = fs::remove_dir_all(&session_dir);
    fs::create_dir_all(&session_dir)
        .map_err(|e| format!("无法创建会话目录 {}: {}", session_dir.display(), e))?;

    let _ = GLOBAL_SESSION_DIR.set(session_dir.clone());
    win::install_ctrl_handler();
    let _guard = SessionGuard {
        dir: session_dir.clone(),
    };

    if let Some(ref p) = cfg.dev_html {
        if !p.is_file() {
            return Err(format!("--dev-html 指定的文件不存在: {}", p.display()));
        }
    }

    let (listener, port, fell_back) = bind_preferred_port(cfg.preferred_port)
        .map_err(|e| format!("无法绑定本机端口 (127.0.0.1): {}", e))?;

    let url = format!("http://127.0.0.1:{}", port);
    println!("============================================================");
    println!("  EdgeTools 流量分析工作台 v{} (纯 Rust 便携单文件版)", APP_VERSION);
    println!("  访问地址 : {}", url);
    if fell_back {
        println!("  端口提示 : 首选端口不可用，已自动切换至空闲端口 {}", port);
    }
    println!("  临时目录 : {}", session_dir.display());
    println!("  退出提示 : 关闭本窗口或按 Ctrl+C 即可停止服务并清理临时文件");
    println!("============================================================");

    if !cfg.no_open {
        win::open_browser(&url);
    }

    let state = Arc::new(AppState {
        port,
        session_dir,
        dev_html: cfg.dev_html.clone(),
        samples_dir: cfg.samples_dir.clone(),
        handles: Mutex::new(HashMap::new()),
        shutdown: AtomicBool::new(false),
    });

    for incoming in listener.incoming() {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let mut backup = stream.try_clone().ok();
            let res = panic::catch_unwind(panic::AssertUnwindSafe(|| handle_connection(stream, st)));
            if let Err(err) = res {
                let msg = if let Some(s) = err.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = err.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "未知内部异常".to_string()
                };
                write_error_log("worker_panic", &msg);
                if let Some(ref mut s) = backup {
                    send_error(s, 500, "内部处理异常，请查看 last_error.log");
                }
            }
        });
    }

    Ok(())
}

fn main() {
    win::init_console();

    panic::set_hook(Box::new(|info| {
        write_error_log("panic", &info.to_string());
    }));

    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            write_error_log("args", &msg);
            eprintln!("[参数错误] {}", msg);
            std::process::exit(2);
        }
    };

    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| run(&cfg)));
    let fatal_msg = match result {
        Ok(Ok(())) => return,
        Ok(Err(e)) => e,
        Err(err) => {
            let detail = if let Some(s) = err.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = err.downcast_ref::<String>() {
                s.clone()
            } else {
                "未知严重错误".to_string()
            };
            format!("程序发生未预期异常：{}", detail)
        }
    };

    write_error_log("fatal", &fatal_msg);
    let log_path = error_log_path();
    let full = format!("{}\n\n详细日志已写入：\n{}", fatal_msg, log_path.display());
    eprintln!("\n[启动失败] {}\n", full);
    if !cfg.no_open {
        win::show_error_dialog("EdgeTools 流量分析工作台 - 启动失败", &full);
    }
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_percent_decode_and_query() {
        assert_eq!(percent_decode("%E6%B5%81%E9%87%8F.pcapng"), "流量.pcapng");
        assert_eq!(percent_decode("a+b%20c%2F"), "a b c/");
        let (p, q) = split_path_query("/api/upload?name=%E6%B5%81%E9%87%8F.pcapng&invertY=1");
        assert_eq!(p, "/api/upload");
        assert_eq!(q.get("name").map(|s| s.as_str()), Some("流量.pcapng"));
        assert_eq!(q.get("invertY").map(|s| s.as_str()), Some("1"));
    }

    #[test]
    fn test_host_and_origin_validation() {
        assert!(is_allowed_host("127.0.0.1:18765", 18765));
        assert!(is_allowed_host("localhost:18765", 18765));
        assert!(is_allowed_host("LOCALHOST", 18765));
        assert!(!is_allowed_host("evil.com", 18765));
        assert!(!is_allowed_host("127.0.0.1:9999", 18765));
        assert!(is_allowed_origin("http://127.0.0.1:18765", 18765));
        assert!(is_allowed_origin("http://localhost:18765", 18765));
        assert!(!is_allowed_origin("http://evil.com", 18765));
    }

    #[test]
    fn test_sanitize_disk_name() {
        let (disp, clean) = sanitize_disk_name("C:\\dir\\流量.pcapng", 42);
        assert_eq!(disp, "流量.pcapng");
        assert!(clean.ends_with(".pcapng"));
        assert!(is_valid_flat_filename(&clean));
        let (disp2, clean2) = sanitize_disk_name("..\\secret..cap", 7);
        assert_eq!(disp2, "secret..cap");
        assert!(!clean2.contains(".."));
        assert!(is_valid_flat_filename(&clean2));
    }

    #[test]
    fn test_port_fallback() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let busy_port = occupied.local_addr().unwrap().port();
        let (_listener, got_port, fell_back) = bind_preferred_port(Some(busy_port)).unwrap();
        assert_ne!(got_port, busy_port);
        assert!(fell_back);
    }

    #[test]
    fn test_stream_id_validation() {
        assert!(is_valid_stream_id("tcp:0"));
        assert!(is_valid_stream_id("udp:42"));
        assert!(!is_valid_stream_id("icmp:0"));
        assert!(!is_valid_stream_id("tcp:../1"));
        assert!(!is_valid_stream_id("tcp:"));
    }
}
