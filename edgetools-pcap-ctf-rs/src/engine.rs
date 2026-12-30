//! Unified 5-action CTFer engine (`triage`, `hunt`, `decode`, `stream`, `carve`) + full `all` bundle.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::carve::{carve_all, CarvedObject};
use crate::crypto::{base64_encode, hex_encode, sha256_hex};
use crate::ctf_hunt::{run_ctf_hunts, CtfReport};
use crate::dns_icmp::{analyze_covert_channels, CovertReport};
use crate::forensics::{analyze_forensics, ForensicsReport, JavaClassReport, JavaSerializedReport};
use crate::http::{analyze_http, HttpAnalysis};
use crate::json::JsonValue;
use crate::net::{analyze_network, format_tcp_flags, L4Info, NetworkAnalysis};
use crate::pcap::{link_type_name, parse_capture, ParsedCapture};
use crate::progress::ProgressReporter;
use crate::request::{ActionKind, ActionRequest, DecodeKind, Direction, HuntKind, StreamView};
use crate::sandbox::{resolve_input_path, resolve_output_dir, write_flat_artifact, ArtifactInfo};
use crate::usb::{analyze_usb, render_mouse_csv, render_mouse_svg, UsbAnalysis};
use crate::{MAX_OUTPUT_FILES, MAX_STDOUT_BYTES, SCHEMA_VERSION, TOOL_ID, TOOL_VERSION};

pub struct CtfAnalysis {
    pub file_name: String,
    pub file_size: u64,
    pub file_sha256: String,
    pub capture: ParsedCapture,
    pub net: NetworkAnalysis,
    pub http: HttpAnalysis,
    pub covert: CovertReport,
    pub usb: UsbAnalysis,
    pub ctf: CtfReport,
    pub forensics: ForensicsReport,
    pub carved: Vec<CarvedObject>,
}

pub fn analyze_file(req: &ActionRequest) -> Result<CtfAnalysis, (&'static str, String)> {
    let progress = ProgressReporter::new(req.emit_progress);
    progress.emit("input", 5, "Resolving capture input");
    let path = resolve_input_path(req.input_file.as_deref()).map_err(|e| (e.code, e.message))?;
    let meta = fs::metadata(&path).map_err(|e| ("FILE_NOT_FOUND", format!("stat failed: {}", e)))?;
    if meta.len() > req.max_input_bytes {
        return Err((
            "FILE_TOO_LARGE",
            format!("file {} bytes > limit {} bytes", meta.len(), req.max_input_bytes),
        ));
    }
    let bytes = fs::read(&path).map_err(|e| ("FILE_NOT_FOUND", format!("read failed: {}", e)))?;
    let file_sha256 = format!("sha256:{}", sha256_hex(&bytes));
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "capture.pcap".to_string());

    progress.emit("parse", 20, "Parsing PCAP/PCAPNG packets");
    let capture = parse_capture(&bytes, req.max_packets).map_err(|e| (e.code, e.message))?;

    progress.emit("reassemble", 40, "Reassembling TCP/UDP flows & USB HID");
    let net = analyze_network(&capture.packets);
    let usb = analyze_usb(&capture.packets);

    progress.emit("protocols", 65, "Analyzing HTTP/206, DNS/ICMP/TTL/Timing covert channels");
    let http = analyze_http(&net);
    let covert = analyze_covert_channels(&net);

    progress.emit("hunt", 82, "Running Forensics, SQLi, Webshell, Flag, FTP/SMTP, and carving scans");
    let forensics = analyze_forensics(&net, &http, req.key.as_deref());
    let ctf = run_ctf_hunts(
        &net,
        &http,
        &covert,
        &usb,
        &forensics,
        req.key.as_deref(),
        req.flag_pattern.as_deref(),
    );
    let carved = carve_all(&net, &http, &ctf, &forensics);

    progress.emit("done", 100, "CTF analysis complete");
    Ok(CtfAnalysis {
        file_name,
        file_size: bytes.len() as u64,
        file_sha256,
        capture,
        net,
        http,
        covert,
        usb,
        ctf,
        forensics,
        carved,
    })
}

pub fn build_rejected_envelope(action: Option<&str>, code: &str, message: &str) -> JsonValue {
    let mut msg = message.to_string();
    let mut trunc = false;
    if msg.chars().count() > 4096 {
        msg = msg.chars().take(4093).collect::<String>() + "...";
        trunc = true;
    }
    let mut entries = vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        ("tool", JsonValue::str_val(TOOL_ID)),
        ("version", JsonValue::str_val(TOOL_VERSION)),
    ];
    if let Some(a) = action {
        entries.push(("action", JsonValue::str_val(a)));
    }
    entries.push(("status", JsonValue::str_val("rejected")));
    entries.push((
        "error",
        JsonValue::obj(vec![
            ("code", JsonValue::str_val(code)),
            ("message", JsonValue::str_val(msg)),
        ]),
    ));
    entries.push((
        "budget",
        JsonValue::obj(vec![
            ("truncated", JsonValue::Bool(trunc)),
            ("bytes", JsonValue::Uint(0)),
            ("limit", JsonValue::Uint(MAX_STDOUT_BYTES as u64)),
        ]),
    ));
    let mut env = JsonValue::obj(entries);
    recompute_budget_bytes(&mut env);
    env
}

fn artifact_json(a: &ArtifactInfo) -> JsonValue {
    JsonValue::obj(vec![
        ("name", JsonValue::str_val(&a.name)),
        ("format", JsonValue::str_val(&a.format)),
        ("sizeBytes", JsonValue::Uint(a.size_bytes)),
        ("sha256", JsonValue::str_val(&a.sha256)),
    ])
}

fn build_success_envelope(
    action: &str,
    result: JsonValue,
    mut artifacts: Vec<ArtifactInfo>,
    out_dir: Option<&Path>,
    enforce_16k: bool,
) -> JsonValue {
    let mut env = JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        ("tool", JsonValue::str_val(TOOL_ID)),
        ("version", JsonValue::str_val(TOOL_VERSION)),
        ("action", JsonValue::str_val(action)),
        ("status", JsonValue::str_val("succeeded")),
        ("result", result),
        ("artifacts", JsonValue::Array(artifacts.iter().map(artifact_json).collect())),
        (
            "budget",
            JsonValue::obj(vec![
                ("truncated", JsonValue::Bool(false)),
                ("bytes", JsonValue::Uint(0)),
                ("limit", JsonValue::Uint(MAX_STDOUT_BYTES as u64)),
            ]),
        ),
    ]);
    recompute_budget_bytes(&mut env);
    if !enforce_16k || env.to_compact_string().len() <= MAX_STDOUT_BYTES {
        return env;
    }

    let overflow_name = format!("{}_full.json", action);
    let mut wrote_overflow = false;
    if let Some(dir) = out_dir {
        if artifacts.len() < MAX_OUTPUT_FILES {
            let full = env.to_compact_string().into_bytes();
            if let Ok(info) = write_flat_artifact(dir, &overflow_name, "json", &full, artifacts.len()) {
                artifacts.push(info);
                set_obj_field(&mut env, "artifacts", JsonValue::Array(artifacts.iter().map(artifact_json).collect()));
                wrote_overflow = true;
            }
        }
    }
    set_budget_field(&mut env, "truncated", JsonValue::Bool(true));
    if wrote_overflow {
        set_budget_field(&mut env, "overflowFile", JsonValue::str_val(&overflow_name));
    }

    for _ in 0..128 {
        let cur = recompute_budget_bytes(&mut env);
        if cur <= MAX_STDOUT_BYTES { break; }
        let mut path = Vec::new();
        let mut best: Option<(Vec<String>, usize, usize)> = None;
        if let Some(r) = env.get("result") {
            find_largest_array(r, &mut path, &mut best);
        }
        if let Some((bp, _, _)) = best {
            if let Some(rm) = get_obj_field_mut(&mut env, "result") {
                if shrink_array(rm, &bp, cur, MAX_STDOUT_BYTES) {
                    continue;
                }
            }
        }
        if let Some(rm) = get_obj_field_mut(&mut env, "result") {
            if clip_strings(rm, 200) {
                continue;
            }
        }
        break;
    }
    let final_len = recompute_budget_bytes(&mut env);
    if final_len > MAX_STDOUT_BYTES {
        if let Some(rm) = get_obj_field_mut(&mut env, "result") {
            clip_strings(rm, 80);
        }
        recompute_budget_bytes(&mut env);
    }
    env
}

fn set_obj_field(obj: &mut JsonValue, key: &str, val: JsonValue) {
    if let JsonValue::Object(ref mut e) = obj {
        if let Some((_, s)) = e.iter_mut().find(|(k, _)| k == key) {
            *s = val;
        } else {
            e.push((key.to_string(), val));
        }
    }
}

fn get_obj_field_mut<'a>(obj: &'a mut JsonValue, key: &str) -> Option<&'a mut JsonValue> {
    match obj {
        JsonValue::Object(e) => e.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn set_budget_field(root: &mut JsonValue, key: &str, val: JsonValue) {
    if let Some(b) = get_obj_field_mut(root, "budget") {
        set_obj_field(b, key, val);
    }
}

fn recompute_budget_bytes(root: &mut JsonValue) -> usize {
    for _ in 0..4 {
        let l = root.to_compact_string().len();
        set_budget_field(root, "bytes", JsonValue::Uint(l as u64));
    }
    root.to_compact_string().len()
}

fn find_largest_array(val: &JsonValue, path: &mut Vec<String>, best: &mut Option<(Vec<String>, usize, usize)>) {
    match val {
        JsonValue::Object(e) => {
            for (k, v) in e {
                path.push(k.clone());
                find_largest_array(v, path, best);
                path.pop();
            }
        }
        JsonValue::Array(a) if !a.is_empty() => {
            let b = val.to_compact_string().len();
            let take = match best {
                None => true,
                Some((_, bb, bl)) => (a.len() > 1 && *bl <= 1) || (b > *bb && (a.len() > 1 || *bl <= 1)),
            };
            if take { *best = Some((path.clone(), b, a.len())); }
        }
        _ => {}
    }
}

fn shrink_array(root: &mut JsonValue, path: &[String], cur: usize, cap: usize) -> bool {
    let mut c = root;
    for seg in path {
        let Some(n) = get_obj_field_mut(c, seg) else { return false; };
        c = n;
    }
    if let JsonValue::Array(ref mut a) = c {
        if a.is_empty() { return false; }
        if a.len() > 1 {
            let ratio = (cur.saturating_sub(cap)) as f64 / (cur.max(1) as f64);
            let keep = (1.0 - ratio).clamp(0.25, 0.75);
            let mut nl = ((a.len() as f64) * keep).floor() as usize;
            if nl >= a.len() { nl = a.len() - 1; }
            a.truncate(nl.max(if ratio > 0.85 { 0 } else { 1 }));
            return true;
        }
        if clip_strings(&mut a[0], 140) { return true; }
        a.clear();
        return true;
    }
    false
}

fn clip_strings(val: &mut JsonValue, max_chars: usize) -> bool {
    let mut changed = false;
    match val {
        JsonValue::Str(ref mut s) => {
            if s.chars().count() > max_chars {
                let mut c: String = s.chars().take(max_chars.saturating_sub(3)).collect();
                c.push_str("...");
                *s = c;
                changed = true;
            }
        }
        JsonValue::Array(a) => { for it in a { changed |= clip_strings(it, max_chars); } }
        JsonValue::Object(e) => { for (_, v) in e { changed |= clip_strings(v, max_chars); } }
        _ => {}
    }
    changed
}

pub fn dispatch_json(req: &ActionRequest) -> Result<JsonValue, JsonValue> {
    let act = req.action.as_str();
    let analysis = analyze_file(req).map_err(|(c, m)| build_rejected_envelope(Some(act), c, &m))?;
    let want_write = (req.action == ActionKind::Carve && (req.export || !req.outputs.is_empty()))
        || (req.action == ActionKind::Decode && req.decode_kind == DecodeKind::UsbMouse && (req.export || !req.outputs.is_empty()));
    let out_dir = resolve_output_dir(req.output_dir.as_deref(), want_write)
        .map_err(|e| build_rejected_envelope(Some(act), e.code, &e.message))?;

    let (result, artifacts) = match req.action {
        ActionKind::Triage => (build_triage_json(&analysis), Vec::new()),
        ActionKind::Hunt => (build_hunt_json(&analysis, req), Vec::new()),
        ActionKind::Decode => build_decode_json(&analysis, req, out_dir.as_deref())
            .map_err(|(c, m)| build_rejected_envelope(Some(act), c, &m))?,
        ActionKind::Stream => (
            build_stream_json(&analysis, req)
                .map_err(|m| build_rejected_envelope(Some(act), "NOT_FOUND", &m))?,
            Vec::new(),
        ),
        ActionKind::Carve => build_carve_json(&analysis, req, out_dir.as_deref())
            .map_err(|(c, m)| build_rejected_envelope(Some(act), c, &m))?,
    };

    Ok(build_success_envelope(act, result, artifacts, out_dir.as_deref(), true))
}

pub fn build_triage_json(a: &CtfAnalysis) -> JsonValue {
    let mut proto_map = BTreeMap::new();
    for (k, &v) in &a.net.protocol_counts {
        proto_map.insert(k.clone(), JsonValue::Uint(v as u64));
    }
    if !a.http.txns.is_empty() {
        proto_map.insert("HTTP".to_string(), JsonValue::Uint(a.http.txns.len() as u64));
    }
    if !a.covert.dns_records.is_empty() {
        proto_map.insert("DNS".to_string(), JsonValue::Uint(a.covert.dns_records.len() as u64));
    }

    let flags: Vec<JsonValue> = a.ctf.flags.iter().take(12).map(|f| {
        JsonValue::obj(vec![
            ("value", JsonValue::str_val(&f.value)),
            ("source", JsonValue::str_val(&f.source)),
            ("anchor", JsonValue::str_val(&f.anchor)),
            ("decodeChain", JsonValue::Array(f.decode_chain.iter().map(JsonValue::str_val).collect())),
        ])
    }).collect();

    let mut alerts = Vec::new();
    let mut next_actions = Vec::new();
    if !a.usb.keyboards.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("usb_keyboard")),
            ("count", JsonValue::Uint(a.usb.keyboards.len() as u64)),
            ("preview", JsonValue::str_val(clip_preview(&a.usb.keyboards[0].replayed_text, 80))),
        ]));
        next_actions.push(JsonValue::str_val(format!("usb {}", a.file_name)));
    }
    if !a.usb.mice.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("usb_mouse")),
            ("count", JsonValue::Uint(a.usb.mice.len() as u64)),
            ("preview", JsonValue::str_val(format!("{} points ({} clicks)", a.usb.mice[0].points.len(), a.usb.mice[0].click_points))),
        ]));
        next_actions.push(JsonValue::str_val(format!("mouse {} -o out", a.file_name)));
    }
    if !a.ctf.sqli.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("blind_sqli")),
            ("count", JsonValue::Uint(a.ctf.sqli.len() as u64)),
            ("preview", JsonValue::str_val(format!("{}: {}", a.ctf.sqli[0].mode, a.ctf.sqli[0].reconstructed))),
        ]));
        next_actions.push(JsonValue::str_val(format!("sqli {}", a.file_name)));
    }
    if a.forensics.shiro.total_requests > 0 {
        let preview = if let Some(ref mk) = a.forensics.shiro.matched_key {
            format!("{} reqs, key={}", a.forensics.shiro.total_requests, mk)
        } else {
            format!("{} reqs ({} deleteMe)", a.forensics.shiro.total_requests, a.forensics.shiro.delete_me_responses)
        };
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("shiro_activity")),
            ("count", JsonValue::Uint(a.forensics.shiro.total_requests as u64)),
            ("preview", JsonValue::str_val(preview)),
        ]));
    }
    if !a.forensics.java_classes.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("java_bytecode")),
            ("count", JsonValue::Uint(a.forensics.java_classes.len() as u64)),
            ("preview", JsonValue::str_val(format!("{} ({})", a.forensics.java_classes[0].this_class, a.forensics.java_classes[0].classification))),
        ]));
    }
    let cmd_hits: Vec<_> = a.forensics.suspicious_headers.iter().filter(|h| h.kind == "b64_command").collect();
    if !cmd_hits.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("http_cmd_exec")),
            ("count", JsonValue::Uint(cmd_hits.len() as u64)),
            ("preview", JsonValue::str_val(format!("{}: {}", cmd_hits[0].name, clip_preview(cmd_hits[0].decoded_value.as_deref().unwrap_or(""), 48)))),
        ]));
    }
    if !a.forensics.suspicious_headers.is_empty() && cmd_hits.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("suspicious_headers")),
            ("count", JsonValue::Uint(a.forensics.suspicious_headers.len() as u64)),
            ("preview", JsonValue::str_val(format!("{}: {}", a.forensics.suspicious_headers[0].name, clip_preview(&a.forensics.suspicious_headers[0].value, 48)))),
        ]));
    }
    if !a.ctf.webshells.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("webshell")),
            ("count", JsonValue::Uint(a.ctf.webshells.len() as u64)),
            ("preview", JsonValue::str_val(format!("family={}", a.ctf.webshells[0].family))),
        ]));
        next_actions.push(JsonValue::str_val(format!("webshell {}", a.file_name)));
    }
    if !a.covert.dns_exfil.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("dns_exfil")),
            ("count", JsonValue::Uint(a.covert.dns_exfil.len() as u64)),
            ("preview", JsonValue::str_val(format!("{} -> {}", a.covert.dns_exfil[0].encoding, clip_preview(&a.covert.dns_exfil[0].decoded, 64)))),
        ]));
        next_actions.push(JsonValue::str_val(format!("dns {}", a.file_name)));
    }
    if let Some(ref ic) = a.covert.icmp {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("icmp_covert")),
            ("count", JsonValue::Uint(ic.packet_count as u64)),
            ("preview", JsonValue::str_val(clip_preview(&ic.unique_payload_text, 64))),
        ]));
        next_actions.push(JsonValue::str_val(format!("icmp {}", a.file_name)));
    }
    if !a.covert.header_and_timing.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("header_or_timing_covert")),
            ("count", JsonValue::Uint(a.covert.header_and_timing.len() as u64)),
            ("preview", JsonValue::str_val(format!("{}: {}", a.covert.header_and_timing[0].kind, clip_preview(&a.covert.header_and_timing[0].decoded, 48)))),
        ]));
        next_actions.push(JsonValue::str_val(format!("timing {}", a.file_name)));
    }
    if !a.http.range_files.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("http_206_range")),
            ("count", JsonValue::Uint(a.http.range_files.len() as u64)),
            ("preview", JsonValue::str_val(format!("{} ({:.0}%)", a.http.range_files[0].key, a.http.range_files[0].coverage_pct))),
        ]));
    }
    if !a.ctf.creds.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("credentials")),
            ("count", JsonValue::Uint(a.ctf.creds.len() as u64)),
            ("preview", JsonValue::str_val(format!("{}: {}", a.ctf.creds[0].protocol, a.ctf.creds[0].username))),
        ]));
        next_actions.push(JsonValue::str_val(format!("creds {}", a.file_name)));
    }
    if !a.carved.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("carved_files")),
            ("count", JsonValue::Uint(a.carved.len() as u64)),
            ("preview", JsonValue::str_val(a.carved.iter().take(4).map(|c| c.suggested_name.as_str()).collect::<Vec<_>>().join(", "))),
        ]));
        next_actions.push(JsonValue::str_val(format!("carve {} -o out", a.file_name)));
    }
    if !a.ctf.transcripts.is_empty() {
        alerts.push(JsonValue::obj(vec![
            ("kind", JsonValue::str_val("plaintext_protocols")),
            ("count", JsonValue::Uint(a.ctf.transcripts.len() as u64)),
            ("preview", JsonValue::str_val(a.ctf.transcripts.iter().map(|t| t.protocol.as_str()).collect::<Vec<_>>().join(", "))),
        ]));
        next_actions.push(JsonValue::str_val(format!("ftp {}", a.file_name)));
    }

    let mut convs = a.net.streams.iter().collect::<Vec<_>>();
    convs.sort_by(|x, y| y.total_bytes.cmp(&x.total_bytes).then_with(|| x.id.cmp(&y.id)));
    let top_streams: Vec<JsonValue> = convs.into_iter().take(8).map(|s| {
        JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&s.id)),
            ("proto", JsonValue::str_val(s.proto.as_str())),
            ("client", JsonValue::str_val(format!("{}:{}", s.client_ip, s.client_port))),
            ("server", JsonValue::str_val(format!("{}:{}", s.server_ip, s.server_port))),
            ("bytes", JsonValue::Uint(s.total_bytes as u64)),
            ("packets", JsonValue::Uint(s.packet_count as u64)),
        ])
    }).collect();

    JsonValue::obj(vec![
        (
            "file",
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(&a.file_name)),
                ("sizeBytes", JsonValue::Uint(a.file_size)),
                ("sha256", JsonValue::str_val(&a.file_sha256)),
                ("format", JsonValue::str_val(a.capture.format.as_str())),
                ("linkTypes", JsonValue::Array(a.capture.link_types.iter().map(|&l| JsonValue::str_val(link_type_name(l))).collect())),
                ("packetCount", JsonValue::Uint(a.capture.packets.len() as u64)),
                ("streamCount", JsonValue::Uint(a.net.streams.len() as u64)),
                ("malformedPackets", JsonValue::Uint(a.capture.malformed_packets as u64)),
                ("truncatedAtByte", a.capture.truncated_at_byte.map(JsonValue::Uint).unwrap_or(JsonValue::Null)),
            ]),
        ),
        ("protocols", JsonValue::btree_obj(proto_map)),
        ("flagHits", JsonValue::Array(flags)),
        ("alerts", JsonValue::Array(alerts)),
        ("topStreams", JsonValue::Array(top_streams)),
        ("suggestedNext", JsonValue::Array(next_actions.into_iter().take(6).collect())),
    ])
}

pub fn build_hunt_json(a: &CtfAnalysis, req: &ActionRequest) -> JsonValue {
    let mut sections = Vec::new();
    let want = |k: HuntKind| req.hunt_kind == HuntKind::All || req.hunt_kind == k;

    if want(HuntKind::Flags) {
        let items: Vec<JsonValue> = a.ctf.flags.iter().take(req.limit).map(|f| {
            JsonValue::obj(vec![
                ("value", JsonValue::str_val(&f.value)),
                ("source", JsonValue::str_val(&f.source)),
                ("anchor", JsonValue::str_val(&f.anchor)),
                ("decodeChain", JsonValue::Array(f.decode_chain.iter().map(JsonValue::str_val).collect())),
            ])
        }).collect();
        sections.push(("flags", JsonValue::Array(items)));
    }
    if want(HuntKind::Creds) {
        let items: Vec<JsonValue> = a.ctf.creds.iter().take(req.limit).map(|c| {
            JsonValue::obj(vec![
                ("protocol", JsonValue::str_val(&c.protocol)),
                ("streamId", JsonValue::str_val(&c.stream_id)),
                ("kind", JsonValue::str_val(&c.kind)),
                ("username", JsonValue::str_val(&c.username)),
                ("secret", JsonValue::str_val(&c.secret)),
            ])
        }).collect();
        sections.push(("creds", JsonValue::Array(items)));
    }
    if want(HuntKind::Uploads) {
        let items: Vec<JsonValue> = a.http.uploads.iter().take(req.limit).map(|u| {
            JsonValue::obj(vec![
                ("streamId", JsonValue::str_val(&u.stream_id)),
                ("txnId", JsonValue::str_val(&u.txn_id)),
                ("filename", JsonValue::str_val(&u.filename)),
                ("contentType", JsonValue::str_val(&u.content_type)),
                ("sizeBytes", JsonValue::Uint(u.data.len() as u64)),
                ("sha256", JsonValue::str_val(format!("sha256:{}", u.sha256))),
            ])
        }).collect();
        sections.push(("uploads", JsonValue::Array(items)));
    }
    if want(HuntKind::Sqli) {
        let items: Vec<JsonValue> = a.ctf.sqli.iter().map(|s| {
            JsonValue::obj(vec![
                ("mode", JsonValue::str_val(&s.mode)),
                ("endpoint", JsonValue::str_val(&s.endpoint)),
                ("sampleCount", JsonValue::Uint(s.sample_count as u64)),
                ("positionsRecovered", JsonValue::Uint(s.positions_recovered as u64)),
                ("reconstructed", JsonValue::str_val(&s.reconstructed)),
                ("detail", JsonValue::str_val(&s.detail)),
            ])
        }).collect();
        sections.push(("sqli", JsonValue::Array(items)));
    }
    if want(HuntKind::Webshell) {
        let items: Vec<JsonValue> = a.ctf.webshells.iter().take(req.limit).map(|w| {
            JsonValue::obj(vec![
                ("family", JsonValue::str_val(&w.family)),
                ("streamId", JsonValue::str_val(&w.stream_id)),
                ("txnId", JsonValue::str_val(&w.txn_id)),
                ("path", JsonValue::str_val(&w.path)),
                ("keyUsed", w.key_used.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
                ("reqDecoded", JsonValue::str_val(clip_preview(&w.req_decoded, 400))),
                ("resDecoded", JsonValue::str_val(clip_preview(&w.res_decoded, 400))),
            ])
        }).collect();
        sections.push(("webshells", JsonValue::Array(items)));
    }
    if want(HuntKind::DnsExfil) {
        let items: Vec<JsonValue> = a.covert.dns_exfil.iter().map(|d| {
            JsonValue::obj(vec![
                ("baseDomain", JsonValue::str_val(&d.base_domain)),
                ("uniqueLabels", JsonValue::Uint(d.unique_labels as u64)),
                ("encoding", JsonValue::str_val(&d.encoding)),
                ("decoded", JsonValue::str_val(&d.decoded)),
            ])
        }).collect();
        sections.push(("dnsExfil", JsonValue::Array(items)));
    }
    if want(HuntKind::IcmpCovert) {
        let v = match &a.covert.icmp {
            Some(ic) => JsonValue::obj(vec![
                ("packetCount", JsonValue::Uint(ic.packet_count as u64)),
                ("payloadText", JsonValue::str_val(clip_preview(&ic.unique_payload_text, 600))),
                ("lengthAsAscii", ic.length_as_ascii.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
                ("ttlDecoded", ic.ttl_decoded.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
            ]),
            None => JsonValue::Null,
        };
        sections.push(("icmpCovert", v));
    }
    if want(HuntKind::HeaderCovert) || want(HuntKind::Timing) {
        let items: Vec<JsonValue> = a.covert.header_and_timing.iter()
            .filter(|h| req.hunt_kind == HuntKind::All || (req.hunt_kind == HuntKind::Timing && h.kind == "timing_binary") || (req.hunt_kind == HuntKind::HeaderCovert && h.kind != "timing_binary"))
            .map(|h| {
                JsonValue::obj(vec![
                    ("kind", JsonValue::str_val(&h.kind)),
                    ("flowAnchor", JsonValue::str_val(&h.flow_anchor)),
                    ("sampleCount", JsonValue::Uint(h.sample_count as u64)),
                    ("decoded", JsonValue::str_val(&h.decoded)),
                    ("detail", JsonValue::str_val(&h.detail)),
                ])
            }).collect();
        sections.push(("headerAndTiming", JsonValue::Array(items)));
    }
    if want(HuntKind::Strings) {
        let mut hits = Vec::new();
        let needle = req.query.as_deref().unwrap_or("").to_ascii_lowercase();
        for st in &a.net.streams {
            for (dir, buf) in [("c2s", &st.c2s), ("s2c", &st.s2c)] {
                let s = String::from_utf8_lossy(buf);
                for line in s.lines() {
                    let t = line.trim();
                    if t.len() >= 6 && (needle.is_empty() || t.to_ascii_lowercase().contains(&needle)) {
                        hits.push(JsonValue::obj(vec![
                            ("streamId", JsonValue::str_val(&st.id)),
                            ("direction", JsonValue::str_val(dir)),
                            ("text", JsonValue::str_val(clip_preview(t, 160))),
                        ]));
                        if hits.len() >= req.limit { break; }
                    }
                }
                if hits.len() >= req.limit { break; }
            }
            if hits.len() >= req.limit { break; }
        }
        sections.push(("strings", JsonValue::Array(hits)));
    }

    let mut out = vec![("kind", JsonValue::str_val(req.hunt_kind.as_str()))];
    out.extend(sections);
    JsonValue::obj(out)
}

pub fn build_decode_json(
    a: &CtfAnalysis,
    req: &ActionRequest,
    out_dir: Option<&Path>,
) -> Result<(JsonValue, Vec<ArtifactInfo>), (&'static str, String)> {
    let mut artifacts = Vec::new();
    let result = match req.decode_kind {
        DecodeKind::UsbKeyboard => {
            let items: Vec<JsonValue> = a.usb.keyboards.iter().map(|kb| {
                JsonValue::obj(vec![
                    ("endpoint", JsonValue::str_val(&kb.endpoint)),
                    ("reportCount", JsonValue::Uint(kb.report_count as u64)),
                    ("keyEventCount", JsonValue::Uint(kb.key_event_count as u64)),
                    ("replayedText", JsonValue::str_val(&kb.replayed_text)),
                    ("rawTypedText", JsonValue::str_val(&kb.raw_typed_text)),
                ])
            }).collect();
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("usb_keyboard")),
                ("linkFormat", JsonValue::str_val(&a.usb.link_format)),
                ("devices", JsonValue::Array(items)),
            ])
        }
        DecodeKind::UsbMouse => {
            let mut items = Vec::new();
            for (i, m) in a.usb.mice.iter().enumerate() {
                if (req.export || !req.outputs.is_empty()) && out_dir.is_some() {
                    let dir = out_dir.unwrap();
                    let svg_name = req.outputs.get(i * 2).cloned().unwrap_or_else(|| format!("mouse_{:02}.svg", i + 1));
                    let csv_name = req.outputs.get(i * 2 + 1).cloned().unwrap_or_else(|| format!("mouse_{:02}.csv", i + 1));
                    let svg = render_mouse_svg(m, req.invert_y);
                    let csv = render_mouse_csv(m);
                    artifacts.push(write_flat_artifact(dir, &svg_name, "svg", svg.as_bytes(), artifacts.len()).map_err(|e| (e.code, e.message))?);
                    artifacts.push(write_flat_artifact(dir, &csv_name, "csv", csv.as_bytes(), artifacts.len()).map_err(|e| (e.code, e.message))?);
                }
                items.push(JsonValue::obj(vec![
                    ("endpoint", JsonValue::str_val(&m.endpoint)),
                    ("reportCount", JsonValue::Uint(m.report_count as u64)),
                    ("clickPoints", JsonValue::Uint(m.click_points as u64)),
                    ("bbox", JsonValue::obj(vec![
                        ("minX", JsonValue::Int(m.bbox.0 as i64)),
                        ("minY", JsonValue::Int(m.bbox.1 as i64)),
                        ("maxX", JsonValue::Int(m.bbox.2 as i64)),
                        ("maxY", JsonValue::Int(m.bbox.3 as i64)),
                    ])),
                    ("samplePoints", JsonValue::Array(m.points.iter().take(40).map(|p| {
                        JsonValue::obj(vec![
                            ("x", JsonValue::Int(p.x as i64)),
                            ("y", JsonValue::Int(p.y as i64)),
                            ("btn", JsonValue::Uint(p.button as u64)),
                        ])
                    }).collect())),
                ]));
            }
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("usb_mouse")),
                ("linkFormat", JsonValue::str_val(&a.usb.link_format)),
                ("devices", JsonValue::Array(items)),
            ])
        }
        DecodeKind::Http => {
            let txns: Vec<JsonValue> = a.http.txns.iter().take(req.limit).map(|t| {
                JsonValue::obj(vec![
                    ("txnId", JsonValue::str_val(&t.txn_id)),
                    ("streamId", JsonValue::str_val(&t.stream_id)),
                    ("method", JsonValue::str_val(&t.method)),
                    ("host", JsonValue::str_val(&t.host)),
                    ("path", JsonValue::str_val(&t.path)),
                    ("status", JsonValue::Uint(t.status as u64)),
                    ("latencyMs", JsonValue::Uint(t.latency_ms)),
                    ("resDecompressed", JsonValue::Bool(t.res_decompressed)),
                    ("uploadCount", JsonValue::Uint(t.uploads.len() as u64)),
                    ("resPreview", JsonValue::str_val(clip_bytes(&t.res_body, 160))),
                ])
            }).collect();
            let ranges: Vec<JsonValue> = a.http.range_files.iter().map(|rf| {
                JsonValue::obj(vec![
                    ("key", JsonValue::str_val(&rf.key)),
                    ("sliceCount", JsonValue::Uint(rf.slice_count as u64)),
                    ("totalSize", JsonValue::Uint(rf.total_size as u64)),
                    ("coveredBytes", JsonValue::Uint(rf.covered_bytes as u64)),
                    ("coveragePct", JsonValue::Float(rf.coverage_pct)),
                    ("sha256", JsonValue::str_val(format!("sha256:{}", rf.sha256))),
                ])
            }).collect();
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("http")),
                ("transactions", JsonValue::Array(txns)),
                ("rangeReassembled", JsonValue::Array(ranges)),
            ])
        }
        DecodeKind::Dns => {
            let ex: Vec<JsonValue> = a.covert.dns_exfil.iter().map(|d| {
                JsonValue::obj(vec![
                    ("baseDomain", JsonValue::str_val(&d.base_domain)),
                    ("uniqueLabels", JsonValue::Uint(d.unique_labels as u64)),
                    ("encoding", JsonValue::str_val(&d.encoding)),
                    ("decoded", JsonValue::str_val(&d.decoded)),
                ])
            }).collect();
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("dns")),
                ("recordCount", JsonValue::Uint(a.covert.dns_records.len() as u64)),
                ("exfil", JsonValue::Array(ex)),
            ])
        }
        DecodeKind::Icmp => {
            let ic = match &a.covert.icmp {
                Some(i) => JsonValue::obj(vec![
                    ("packetCount", JsonValue::Uint(i.packet_count as u64)),
                    ("payloadText", JsonValue::str_val(clip_preview(&i.unique_payload_text, 600))),
                    ("lengthAsAscii", i.length_as_ascii.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
                    ("ttlDecoded", i.ttl_decoded.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
                ]),
                None => JsonValue::Null,
            };
            JsonValue::obj(vec![("kind", JsonValue::str_val("icmp")), ("icmp", ic)])
        }
        DecodeKind::FtpSmtp => {
            let files: Vec<JsonValue> = a.ctf.proto_files.iter().map(|f| {
                JsonValue::obj(vec![
                    ("source", JsonValue::str_val(&f.source)),
                    ("streamId", JsonValue::str_val(&f.stream_id)),
                    ("filename", JsonValue::str_val(&f.filename)),
                    ("sizeBytes", JsonValue::Uint(f.data.len() as u64)),
                    ("sha256", JsonValue::str_val(format!("sha256:{}", f.sha256))),
                    ("preview", JsonValue::str_val(clip_bytes(&f.data, 120))),
                ])
            }).collect();
            let trs: Vec<JsonValue> = a.ctf.transcripts.iter().map(|t| {
                JsonValue::obj(vec![
                    ("protocol", JsonValue::str_val(&t.protocol)),
                    ("streamId", JsonValue::str_val(&t.stream_id)),
                    ("summary", JsonValue::str_val(&t.summary)),
                    ("text", JsonValue::str_val(clip_preview(&t.text, 500))),
                ])
            }).collect();
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("ftp_smtp")),
                ("files", JsonValue::Array(files)),
                ("transcripts", JsonValue::Array(trs)),
            ])
        }
        DecodeKind::PayloadChain => {
            let chains: Vec<JsonValue> = a.ctf.decode_chains.iter().take(req.limit).map(|d| {
                JsonValue::obj(vec![
                    ("source", JsonValue::str_val(&d.source)),
                    ("anchor", JsonValue::str_val(&d.anchor)),
                    ("chain", JsonValue::Array(d.chain.iter().map(JsonValue::str_val).collect())),
                    ("decoded", JsonValue::str_val(clip_preview(&d.decoded, 300))),
                    ("flagHit", JsonValue::Bool(d.flag_hit)),
                ])
            }).collect();
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val("payload_chain")),
                ("chains", JsonValue::Array(chains)),
            ])
        }
    };
    Ok((result, artifacts))
}

pub fn build_stream_json(a: &CtfAnalysis, req: &ActionRequest) -> Result<JsonValue, String> {
    let tid = req.stream_id.as_deref()
        .or_else(|| a.net.streams.first().map(|s| s.id.as_str()))
        .ok_or_else(|| "no streams available".to_string())?;
    let st = a.net.streams.iter().find(|s| s.id == tid)
        .ok_or_else(|| format!("stream '{}' not found", tid))?;
    let fmt = |buf: &[u8]| {
        let s = req.offset.min(buf.len());
        let e = s.saturating_add(req.length).min(buf.len());
        let sl = &buf[s..e];
        match req.view {
            StreamView::Utf8 | StreamView::Http => clip_bytes(sl, sl.len()),
            StreamView::Hex => hex_encode(sl),
            StreamView::RawB64 => base64_encode(sl),
        }
    };
    let c2s = if matches!(req.direction, Direction::Both | Direction::C2s) {
        JsonValue::str_val(fmt(&st.c2s))
    } else { JsonValue::Null };
    let s2c = if matches!(req.direction, Direction::Both | Direction::S2c) {
        JsonValue::str_val(fmt(&st.s2c))
    } else { JsonValue::Null };
    Ok(JsonValue::obj(vec![
        ("streamId", JsonValue::str_val(&st.id)),
        ("proto", JsonValue::str_val(st.proto.as_str())),
        ("client", JsonValue::str_val(format!("{}:{}", st.client_ip, st.client_port))),
        ("server", JsonValue::str_val(format!("{}:{}", st.server_ip, st.server_port))),
        ("c2sTotalBytes", JsonValue::Uint(st.c2s.len() as u64)),
        ("s2cTotalBytes", JsonValue::Uint(st.s2c.len() as u64)),
        ("c2s", c2s),
        ("s2c", s2c),
    ]))
}

pub fn build_carve_json(
    a: &CtfAnalysis,
    req: &ActionRequest,
    out_dir: Option<&Path>,
) -> Result<(JsonValue, Vec<ArtifactInfo>), (&'static str, String)> {
    let mut artifacts = Vec::new();
    if req.export || !req.outputs.is_empty() {
        let dir = out_dir.ok_or(("OUTPUT_ERROR", "no writable output dir provided".to_string()))?;
        let count = if req.outputs.is_empty() {
            a.carved.len().min(MAX_OUTPUT_FILES)
        } else {
            req.outputs.len().min(a.carved.len()).min(MAX_OUTPUT_FILES)
        };
        for i in 0..count {
            let obj = &a.carved[i];
            let name = req.outputs.get(i).cloned().unwrap_or_else(|| obj.suggested_name.clone());
            artifacts.push(write_flat_artifact(dir, &name, &obj.format, &obj.data, artifacts.len()).map_err(|e| (e.code, e.message))?);
        }
    }
    let items: Vec<JsonValue> = a.carved.iter().take(req.limit).map(|o| {
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&o.id)),
            ("source", JsonValue::str_val(&o.source)),
            ("anchor", JsonValue::str_val(&o.anchor)),
            ("suggestedName", JsonValue::str_val(&o.suggested_name)),
            ("format", JsonValue::str_val(&o.format)),
            ("sizeBytes", JsonValue::Uint(o.data.len() as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", o.sha256))),
        ])
    }).collect();
    Ok((
        JsonValue::obj(vec![
            ("objectCount", JsonValue::Uint(a.carved.len() as u64)),
            ("exportedCount", JsonValue::Uint(artifacts.len() as u64)),
            ("objects", JsonValue::Array(items)),
        ]),
        artifacts,
    ))
}

/// Single-pass unclipped export for the local CTFer WebUI (`web_bundle.json` + flat artifacts).
pub fn export_web_bundle(
    a: &CtfAnalysis,
    req: &ActionRequest,
    out_dir: &Path,
) -> Result<(JsonValue, Vec<String>), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("failed creating '{}': {}", out_dir.display(), e))?;
    let mut saved = Vec::new();
    for obj in &a.carved {
        let p = out_dir.join(&obj.suggested_name);
        fs::write(&p, &obj.data).map_err(|e| format!("failed writing {}: {}", p.display(), e))?;
        saved.push(obj.suggested_name.clone());
    }
    for (i, m) in a.usb.mice.iter().enumerate() {
        let sn = format!("mouse_{:02}.svg", i + 1);
        let cn = format!("mouse_{:02}.csv", i + 1);
        fs::write(out_dir.join(&sn), render_mouse_svg(m, req.invert_y)).map_err(|e| e.to_string())?;
        fs::write(out_dir.join(&cn), render_mouse_csv(m)).map_err(|e| e.to_string())?;
        saved.push(sn);
        saved.push(cn);
    }
    for (i, kb) in a.usb.keyboards.iter().enumerate() {
        let kn = format!("keyboard_{:02}.txt", i + 1);
        let txt = format!("=== REPLAYED ===\n{}\n\n=== RAW TYPED ===\n{}\n", kb.replayed_text, kb.raw_typed_text);
        fs::write(out_dir.join(&kn), txt).map_err(|e| e.to_string())?;
        saved.push(kn);
    }

    let mut req_all = req.clone();
    req_all.hunt_kind = HuntKind::All;
    req_all.limit = 200;

    // Streams (up to 200 sorted by bytes desc)
    let mut convs = a.net.streams.iter().collect::<Vec<_>>();
    convs.sort_by(|x, y| y.total_bytes.cmp(&x.total_bytes).then_with(|| x.id.cmp(&y.id)));
    let streams_json: Vec<JsonValue> = convs.iter().take(200).map(|s| {
        let preview_src = if !s.c2s.is_empty() { &s.c2s } else { &s.s2c };
        JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&s.id)),
            ("proto", JsonValue::str_val(s.proto.as_str())),
            ("client", JsonValue::str_val(format!("{}:{}", s.client_ip, s.client_port))),
            ("server", JsonValue::str_val(format!("{}:{}", s.server_ip, s.server_port))),
            ("bytes", JsonValue::Uint(s.total_bytes as u64)),
            ("c2sBytes", JsonValue::Uint(s.c2s.len() as u64)),
            ("s2cBytes", JsonValue::Uint(s.s2c.len() as u64)),
            ("packets", JsonValue::Uint(s.packet_count as u64)),
            ("firstPkt", JsonValue::Uint(s.first_pkt as u64)),
            ("lastPkt", JsonValue::Uint(s.last_pkt as u64)),
            ("firstTsNs", JsonValue::Uint(s.first_ts_ns)),
            ("lastTsNs", JsonValue::Uint(s.last_ts_ns)),
            ("retransmissions", JsonValue::Uint(s.retransmissions as u64)),
            ("rstCount", JsonValue::Uint(s.rst_count as u64)),
            ("truncated", JsonValue::Bool(s.truncated)),
            ("preview", JsonValue::str_val(clip_bytes(preview_src, 96))),
        ])
    }).collect();

    // Triage with expanded stats & full flags
    let mut triage = build_triage_json(a);
    let duration_ms = if a.net.last_ts_ns >= a.net.first_ts_ns {
        (a.net.last_ts_ns - a.net.first_ts_ns) as f64 / 1_000_000.0
    } else {
        0.0
    };
    set_obj_field(&mut triage, "topStreams", JsonValue::Array(streams_json.clone()));
    set_obj_field(&mut triage, "flagHits", JsonValue::Array(
        a.ctf.flags.iter().map(|f| {
            JsonValue::obj(vec![
                ("value", JsonValue::str_val(&f.value)),
                ("source", JsonValue::str_val(&f.source)),
                ("anchor", JsonValue::str_val(&f.anchor)),
                ("decodeChain", JsonValue::Array(f.decode_chain.iter().map(JsonValue::str_val).collect())),
            ])
        }).collect()
    ));
    set_obj_field(&mut triage, "stats", JsonValue::obj(vec![
        ("durationMs", JsonValue::str_val(format!("{:.2}", duration_ms))),
        ("totalBytes", JsonValue::Uint(a.net.total_bytes)),
        ("firstTsNs", JsonValue::Uint(a.net.first_ts_ns)),
        ("lastTsNs", JsonValue::Uint(a.net.last_ts_ns)),
        ("usbPackets", JsonValue::Uint(a.net.usb_packet_count as u64)),
    ]));

    // Hunt (unclipped webshell previews)
    let mut hunt = build_hunt_json(a, &req_all);
    set_obj_field(&mut hunt, "webshells", JsonValue::Array(
        a.ctf.webshells.iter().take(200).map(|w| {
            JsonValue::obj(vec![
                ("family", JsonValue::str_val(&w.family)),
                ("streamId", JsonValue::str_val(&w.stream_id)),
                ("txnId", JsonValue::str_val(&w.txn_id)),
                ("path", JsonValue::str_val(&w.path)),
                ("keyUsed", w.key_used.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
                ("reqDecoded", JsonValue::str_val(clip_preview(&w.req_decoded, 4096))),
                ("resDecoded", JsonValue::str_val(clip_preview(&w.res_decoded, 4096))),
            ])
        }).collect()
    ));

    // HTTP transactions (up to 250 with headers + body previews)
    let hdr_to_json = |m: &BTreeMap<String, String>| {
        let mut bm = BTreeMap::new();
        for (k, v) in m {
            bm.insert(k.clone(), JsonValue::str_val(v));
        }
        JsonValue::btree_obj(bm)
    };
    let http_txns: Vec<JsonValue> = a.http.txns.iter().take(250).map(|t| {
        let tk = format!("{}#{}", t.stream_id, t.txn_id);
        let (sig_tag, is_noise) = a.forensics.txn_tags.get(&tk).map(|(s, n)| (s.as_str(), *n)).unwrap_or(("", false));
        JsonValue::obj(vec![
            ("txnId", JsonValue::str_val(&t.txn_id)),
            ("streamId", JsonValue::str_val(&t.stream_id)),
            ("method", JsonValue::str_val(&t.method)),
            ("host", JsonValue::str_val(&t.host)),
            ("path", JsonValue::str_val(&t.path)),
            ("status", JsonValue::Uint(t.status as u64)),
            ("reqContentType", JsonValue::str_val(&t.req_content_type)),
            ("resContentType", JsonValue::str_val(&t.res_content_type)),
            ("reqHeaders", hdr_to_json(&t.req_headers)),
            ("resHeaders", hdr_to_json(&t.res_headers)),
            ("reqBodyLen", JsonValue::Uint(t.req_body.len() as u64)),
            ("resBodyLen", JsonValue::Uint(t.res_body.len() as u64)),
            ("reqBodyPreview", JsonValue::str_val(clip_bytes(&t.req_body, 32768))),
            ("resBodyPreview", JsonValue::str_val(clip_bytes(&t.res_body, 32768))),
            ("resDecompressed", JsonValue::Bool(t.res_decompressed)),
            ("reqTsNs", JsonValue::Uint(t.req_ts_ns)),
            ("latencyMs", JsonValue::Uint(t.latency_ms)),
            ("signalTag", JsonValue::str_val(sig_tag)),
            ("isNoise", JsonValue::Bool(is_noise)),
            ("uploadNames", JsonValue::Array(t.uploads.iter().map(|u| JsonValue::str_val(&u.filename)).collect())),
        ])
    }).collect();
    let http_uploads: Vec<JsonValue> = a.http.uploads.iter().map(|u| {
        JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&u.stream_id)),
            ("txnId", JsonValue::str_val(&u.txn_id)),
            ("filename", JsonValue::str_val(&u.filename)),
            ("contentType", JsonValue::str_val(&u.content_type)),
            ("sizeBytes", JsonValue::Uint(u.data.len() as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", u.sha256))),
        ])
    }).collect();
    let http_ranges: Vec<JsonValue> = a.http.range_files.iter().map(|r| {
        JsonValue::obj(vec![
            ("key", JsonValue::str_val(&r.key)),
            ("sliceCount", JsonValue::Uint(r.slice_count as u64)),
            ("totalSize", JsonValue::Uint(r.total_size as u64)),
            ("coveredBytes", JsonValue::Uint(r.covered_bytes as u64)),
            ("coveragePct", JsonValue::str_val(format!("{:.1}", r.coverage_pct))),
            ("sha256", JsonValue::str_val(format!("sha256:{}", r.sha256))),
        ])
    }).collect();

    // DNS records + exfil
    let dns_records: Vec<JsonValue> = a.covert.dns_records.iter().take(500).map(|r| {
        JsonValue::obj(vec![
            ("packetIndex", JsonValue::Uint(r.packet_index as u64)),
            ("isResponse", JsonValue::Bool(r.is_response)),
            ("qname", JsonValue::str_val(&r.qname)),
            ("qtype", JsonValue::str_val(&r.qtype)),
            ("answers", JsonValue::Array(r.answers.iter().map(JsonValue::str_val).collect())),
        ])
    }).collect();
    let dns_exfil: Vec<JsonValue> = a.covert.dns_exfil.iter().map(|d| {
        JsonValue::obj(vec![
            ("baseDomain", JsonValue::str_val(&d.base_domain)),
            ("uniqueLabels", JsonValue::Uint(d.unique_labels as u64)),
            ("encoding", JsonValue::str_val(&d.encoding)),
            ("concatenated", JsonValue::str_val(clip_preview(&d.concatenated, 4096))),
            ("decoded", JsonValue::str_val(clip_preview(&d.decoded, 4096))),
        ])
    }).collect();

    // ICMP covert
    let icmp_json = match &a.covert.icmp {
        Some(ic) => JsonValue::obj(vec![
            ("packetCount", JsonValue::Uint(ic.packet_count as u64)),
            ("payloadText", JsonValue::str_val(clip_preview(&ic.unique_payload_text, 4096))),
            ("lengthAsAscii", ic.length_as_ascii.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
            ("ttlDecoded", ic.ttl_decoded.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
            ("ttlSequence", JsonValue::Array(ic.ttl_sequence.iter().take(500).map(|&t| JsonValue::Uint(t as u64)).collect())),
            ("seqSequence", JsonValue::Array(ic.seq_sequence.iter().take(500).map(|&s| JsonValue::Uint(s as u64)).collect())),
        ]),
        None => JsonValue::Null,
    };

    // Payload chains
    let chains: Vec<JsonValue> = a.ctf.decode_chains.iter().map(|c| {
        JsonValue::obj(vec![
            ("source", JsonValue::str_val(&c.source)),
            ("anchor", JsonValue::str_val(&c.anchor)),
            ("chain", JsonValue::Array(c.chain.iter().map(JsonValue::str_val).collect())),
            ("decoded", JsonValue::str_val(clip_preview(&c.decoded, 4096))),
            ("flagHit", JsonValue::Bool(c.flag_hit)),
        ])
    }).collect();

    // FTP/SMTP/Telnet/IRC
    let proto_files: Vec<JsonValue> = a.ctf.proto_files.iter().map(|f| {
        JsonValue::obj(vec![
            ("source", JsonValue::str_val(&f.source)),
            ("streamId", JsonValue::str_val(&f.stream_id)),
            ("filename", JsonValue::str_val(&f.filename)),
            ("contentType", JsonValue::str_val(&f.content_type)),
            ("sizeBytes", JsonValue::Uint(f.data.len() as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", f.sha256))),
            ("textPreview", JsonValue::str_val(clip_bytes(&f.data, 1024))),
        ])
    }).collect();
    let transcripts: Vec<JsonValue> = a.ctf.transcripts.iter().map(|t| {
        JsonValue::obj(vec![
            ("protocol", JsonValue::str_val(&t.protocol)),
            ("streamId", JsonValue::str_val(&t.stream_id)),
            ("summary", JsonValue::str_val(&t.summary)),
            ("text", JsonValue::str_val(clip_preview(&t.text, 8192))),
        ])
    }).collect();

    // USB keyboard & mouse (with raw points for interactive canvas playback)
    let kbds: Vec<JsonValue> = a.usb.keyboards.iter().map(|k| {
        JsonValue::obj(vec![
            ("endpoint", JsonValue::str_val(&k.endpoint)),
            ("reportCount", JsonValue::Uint(k.report_count as u64)),
            ("keyEventCount", JsonValue::Uint(k.key_event_count as u64)),
            ("replayedText", JsonValue::str_val(&k.replayed_text)),
            ("rawTypedText", JsonValue::str_val(&k.raw_typed_text)),
        ])
    }).collect();
    let mice: Vec<JsonValue> = a.usb.mice.iter().map(|m| {
        let pts: Vec<JsonValue> = m.points.iter().take(20_000).map(|pt| {
            JsonValue::Array(vec![
                JsonValue::Int(pt.x as i64),
                JsonValue::Int(pt.y as i64),
                JsonValue::Uint(pt.button as u64),
                JsonValue::Uint(pt.packet_index as u64),
            ])
        }).collect();
        JsonValue::obj(vec![
            ("endpoint", JsonValue::str_val(&m.endpoint)),
            ("reportCount", JsonValue::Uint(m.report_count as u64)),
            ("clickPoints", JsonValue::Uint(m.click_points as u64)),
            ("bbox", JsonValue::obj(vec![
                ("minX", JsonValue::Int(m.bbox.0 as i64)),
                ("minY", JsonValue::Int(m.bbox.1 as i64)),
                ("maxX", JsonValue::Int(m.bbox.2 as i64)),
                ("maxY", JsonValue::Int(m.bbox.3 as i64)),
            ])),
            ("points", JsonValue::Array(pts)),
        ])
    }).collect();

    // Carved objects with format hints + hex head preview
    let carved_objs: Vec<JsonValue> = a.carved.iter().map(|o| {
        let is_img = matches!(o.format.as_str(), "png" | "jpeg" | "gif");
        let head = &o.data[..o.data.len().min(64)];
        JsonValue::obj(vec![
            ("id", JsonValue::str_val(&o.id)),
            ("source", JsonValue::str_val(&o.source)),
            ("anchor", JsonValue::str_val(&o.anchor)),
            ("suggestedName", JsonValue::str_val(&o.suggested_name)),
            ("format", JsonValue::str_val(&o.format)),
            ("sizeBytes", JsonValue::Uint(o.data.len() as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", o.sha256))),
            ("isImage", JsonValue::Bool(is_img)),
            ("hexHead", JsonValue::str_val(hex_encode(head))),
        ])
    }).collect();

    // First 600 decoded packets (Wireshark-like mini packet table)
    let packets_json: Vec<JsonValue> = a.net.packets.iter().take(600).map(|p| {
        let (proto, src, dst, info) = match &p.l4 {
            L4Info::Tcp { src_port, dst_port, seq, ack, flags, window, payload_len } => (
                "TCP",
                format!("{}:{}", p.src_ip, src_port),
                format!("{}:{}", p.dst_ip, dst_port),
                format!("[{}] Seq={} Ack={} Win={} Len={}", format_tcp_flags(*flags), seq, ack, window, payload_len),
            ),
            L4Info::Udp { src_port, dst_port, payload_len } => (
                if *src_port == 53 || *dst_port == 53 { "DNS" } else { "UDP" },
                format!("{}:{}", p.src_ip, src_port),
                format!("{}:{}", p.dst_ip, dst_port),
                format!("Len={}", payload_len),
            ),
            L4Info::Icmp { is_v6, icmp_type, code, ident, seq, payload_len } => (
                if *is_v6 { "ICMPv6" } else { "ICMP" },
                p.src_ip.clone(),
                p.dst_ip.clone(),
                format!("type={} code={} id={} seq={} Len={}", icmp_type, code, ident, seq, payload_len),
            ),
            L4Info::Arp { op, sender_ip, target_ip } => (
                "ARP",
                sender_ip.clone(),
                target_ip.clone(),
                if *op == 1 { format!("Who has {}? Tell {}", target_ip, sender_ip) } else { format!("{} is at reply", sender_ip) },
            ),
            L4Info::Other { ip_proto, payload_len } => (
                "OTHER",
                p.src_ip.clone(),
                p.dst_ip.clone(),
                format!("proto={} Len={}", ip_proto, payload_len),
            ),
        };
        JsonValue::obj(vec![
            ("i", JsonValue::Uint(p.index as u64)),
            ("tsNs", JsonValue::Uint(p.ts_ns)),
            ("src", JsonValue::str_val(src)),
            ("dst", JsonValue::str_val(dst)),
            ("proto", JsonValue::str_val(proto)),
            ("len", JsonValue::Uint(p.orig_len as u64)),
            ("ttl", JsonValue::Uint(p.ttl as u64)),
            ("ipId", JsonValue::Uint(p.ip_id as u64)),
            ("info", JsonValue::str_val(info)),
            ("streamId", p.stream_id.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
        ])
    }).collect();

    let bundle = JsonValue::obj(vec![
        ("triage", triage),
        ("hunt", hunt),
        ("decode", JsonValue::obj(vec![
            ("http", JsonValue::obj(vec![
                ("txns", JsonValue::Array(http_txns)),
                ("uploads", JsonValue::Array(http_uploads)),
                ("rangeReassembled", JsonValue::Array(http_ranges)),
            ])),
            ("dns", JsonValue::obj(vec![
                ("records", JsonValue::Array(dns_records)),
                ("exfil", JsonValue::Array(dns_exfil)),
            ])),
            ("icmp", JsonValue::obj(vec![("icmp", icmp_json)])),
            ("ftpSmtp", JsonValue::obj(vec![
                ("files", JsonValue::Array(proto_files)),
                ("transcripts", JsonValue::Array(transcripts)),
            ])),
            ("payloadChain", JsonValue::obj(vec![("chains", JsonValue::Array(chains))])),
            ("usbKeyboard", JsonValue::obj(vec![
                ("linkFormat", JsonValue::str_val(&a.usb.link_format)),
                ("devices", JsonValue::Array(kbds)),
            ])),
            ("usbMouse", JsonValue::obj(vec![
                ("linkFormat", JsonValue::str_val(&a.usb.link_format)),
                ("devices", JsonValue::Array(mice)),
            ])),
        ])),
        ("carve", JsonValue::obj(vec![
            ("objectCount", JsonValue::Uint(a.carved.len() as u64)),
            ("objects", JsonValue::Array(carved_objs)),
        ])),
        ("forensics", build_forensics_json(a)),
        ("packets", JsonValue::Array(packets_json)),
        ("packetsTotal", JsonValue::Uint(a.net.packets.len() as u64)),
        ("streams", JsonValue::Array(streams_json)),
        ("exported", JsonValue::Array(saved.iter().map(JsonValue::str_val).collect())),
    ]);
    fs::write(out_dir.join("web_bundle.json"), bundle.to_compact_string()).map_err(|e| e.to_string())?;
    saved.push("web_bundle.json".to_string());
    Ok((bundle, saved))
}

pub fn build_forensics_json(a: &CtfAnalysis) -> JsonValue {
    let f = &a.forensics;
    let jc_to_json = |c: &JavaClassReport| {
        JsonValue::obj(vec![
            ("version", JsonValue::str_val(&c.version)),
            ("thisClass", JsonValue::str_val(&c.this_class)),
            ("superClass", JsonValue::str_val(&c.super_class)),
            ("interfaces", JsonValue::Array(c.interfaces.iter().map(JsonValue::str_val).collect())),
            ("fields", JsonValue::Array(c.fields.iter().map(JsonValue::str_val).collect())),
            ("methods", JsonValue::Array(c.methods.iter().map(JsonValue::str_val).collect())),
            ("stringLiterals", JsonValue::Array(c.string_literals.iter().map(JsonValue::str_val).collect())),
            ("riskyApis", JsonValue::Array(c.risky_apis.iter().map(JsonValue::str_val).collect())),
            ("extractedKeys", JsonValue::Array(c.extracted_keys.iter().map(JsonValue::str_val).collect())),
            ("extractedPaths", JsonValue::Array(c.extracted_paths.iter().map(JsonValue::str_val).collect())),
            ("markers", JsonValue::Array(c.markers.iter().map(JsonValue::str_val).collect())),
            ("classification", JsonValue::str_val(&c.classification)),
            ("byteLen", JsonValue::Uint(c.byte_len as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", c.sha256))),
        ])
    };
    let js_to_json = |s: &JavaSerializedReport| {
        JsonValue::obj(vec![
            ("byteLen", JsonValue::Uint(s.byte_len as u64)),
            ("sha256", JsonValue::str_val(format!("sha256:{}", s.sha256))),
            ("strings", JsonValue::Array(s.strings.iter().map(JsonValue::str_val).collect())),
            ("classNames", JsonValue::Array(s.class_names.iter().map(JsonValue::str_val).collect())),
            ("gadgets", JsonValue::Array(s.gadgets.iter().map(JsonValue::str_val).collect())),
            ("nestedClasses", JsonValue::Array(s.nested_classes.iter().map(jc_to_json).collect())),
        ])
    };
    let shiro_hit_json = |h: &crate::forensics::ShiroKeyHit| {
        JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&h.stream_id)),
            ("txnId", JsonValue::str_val(&h.txn_id)),
            ("method", JsonValue::str_val(&h.method)),
            ("path", JsonValue::str_val(&h.path)),
            ("cookieLen", JsonValue::Uint(h.cookie_len as u64)),
            ("status", JsonValue::Uint(h.status as u64)),
            ("hasDeleteMe", JsonValue::Bool(h.has_delete_me)),
        ])
    };
    let shiro_dec_json = |d: &crate::forensics::ShiroDecryptedPayload| {
        JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&d.stream_id)),
            ("txnId", JsonValue::str_val(&d.txn_id)),
            ("method", JsonValue::str_val(&d.method)),
            ("path", JsonValue::str_val(&d.path)),
            ("keyB64", JsonValue::str_val(&d.key_b64)),
            ("cipherMode", JsonValue::str_val(&d.cipher_mode)),
            ("plaintextLen", JsonValue::Uint(d.plaintext_len as u64)),
            ("format", JsonValue::str_val(&d.format)),
            ("serialized", d.serialized.as_ref().map(js_to_json).unwrap_or(JsonValue::Null)),
        ])
    };

    JsonValue::obj(vec![
        ("shiro", JsonValue::obj(vec![
            ("totalRequests", JsonValue::Uint(f.shiro.total_requests as u64)),
            ("deleteMeResponses", JsonValue::Uint(f.shiro.delete_me_responses as u64)),
            ("distinctCookies", JsonValue::Uint(f.shiro.distinct_cookies as u64)),
            ("probeCount", JsonValue::Uint(f.shiro.probe_count as u64)),
            ("failedKeysTried", JsonValue::Array(f.shiro.failed_keys_tried.iter().map(JsonValue::str_val).collect())),
            ("keyHitTxns", JsonValue::Array(f.shiro.key_hit_txns.iter().map(shiro_hit_json).collect())),
            ("oversizedTxns", JsonValue::Array(f.shiro.oversized_txns.iter().map(shiro_hit_json).collect())),
            ("matchedKey", f.shiro.matched_key.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
            ("matchedMode", f.shiro.matched_mode.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null)),
            ("decrypted", JsonValue::Array(f.shiro.decrypted.iter().map(shiro_dec_json).collect())),
            ("firstTsNs", JsonValue::Uint(f.shiro.first_ts_ns)),
            ("lastTsNs", JsonValue::Uint(f.shiro.last_ts_ns)),
        ])),
        ("javaClasses", JsonValue::Array(f.java_classes.iter().map(jc_to_json).collect())),
        ("javaSerialized", JsonValue::Array(f.java_serialized.iter().map(js_to_json).collect())),
        ("suspiciousHeaders", JsonValue::Array(f.suspicious_headers.iter().take(200).map(|h| {
            JsonValue::obj(vec![
                ("streamId", JsonValue::str_val(&h.stream_id)),
                ("txnId", JsonValue::str_val(&h.txn_id)),
                ("direction", JsonValue::str_val(&h.direction)),
                ("name", JsonValue::str_val(&h.name)),
                ("value", JsonValue::str_val(clip_preview(&h.value, 512))),
                ("decodedValue", h.decoded_value.as_deref().map(|s| JsonValue::str_val(clip_preview(s, 1024))).unwrap_or(JsonValue::Null)),
                ("kind", JsonValue::str_val(&h.kind)),
                ("path", JsonValue::str_val(&h.path)),
            ])
        }).collect())),
        ("decodedFrames", JsonValue::Array(f.decoded_frames.iter().take(100).map(|fr| {
            JsonValue::obj(vec![
                ("streamId", JsonValue::str_val(&fr.stream_id)),
                ("txnId", JsonValue::str_val(&fr.txn_id)),
                ("source", JsonValue::str_val(&fr.source)),
                ("kind", JsonValue::str_val(&fr.kind)),
                ("preview", JsonValue::str_val(&fr.preview)),
                ("decoded", JsonValue::str_val(clip_preview(&fr.decoded, 16384))),
                ("rawLen", JsonValue::Uint(fr.raw_len as u64)),
            ])
        }).collect())),
        ("timeline", JsonValue::Array(f.timeline.iter().map(|e| {
            JsonValue::obj(vec![
                ("tsNs", JsonValue::Uint(e.ts_ns)),
                ("severity", JsonValue::str_val(&e.severity)),
                ("stage", JsonValue::str_val(&e.stage)),
                ("title", JsonValue::str_val(&e.title)),
                ("detail", JsonValue::str_val(clip_preview(&e.detail, 1024))),
                ("streamId", JsonValue::str_val(&e.stream_id)),
                ("txnId", JsonValue::str_val(&e.txn_id)),
            ])
        }).collect())),
        ("hostProfiles", JsonValue::Array(f.host_profiles.iter().map(|hp| {
            JsonValue::obj(vec![
                ("ip", JsonValue::str_val(&hp.ip)),
                ("role", JsonValue::str_val(&hp.role)),
                ("packets", JsonValue::Uint(hp.packets as u64)),
                ("bytes", JsonValue::Uint(hp.bytes)),
                ("peers", JsonValue::Array(hp.peers.iter().map(JsonValue::str_val).collect())),
                ("httpTxns", JsonValue::Uint(hp.http_txns as u64)),
                ("userAgents", JsonValue::Array(hp.user_agents.iter().map(JsonValue::str_val).collect())),
                ("notes", JsonValue::Array(hp.notes.iter().map(JsonValue::str_val).collect())),
            ])
        }).collect())),
    ])
}

/// Human CLI `all -o <dir>` helper: writes all carved files, mouse SVG/CSV, keyboard replay text, and `report.json`.
pub fn export_all_bundle(a: &CtfAnalysis, out_dir: &Path, invert_y: bool) -> Result<Vec<String>, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("failed creating '{}': {}", out_dir.display(), e))?;
    let mut saved = Vec::new();
    for obj in &a.carved {
        let p = out_dir.join(&obj.suggested_name);
        fs::write(&p, &obj.data).map_err(|e| format!("failed writing {}: {}", p.display(), e))?;
        saved.push(obj.suggested_name.clone());
    }
    for (i, m) in a.usb.mice.iter().enumerate() {
        let sn = format!("mouse_{:02}.svg", i + 1);
        let cn = format!("mouse_{:02}.csv", i + 1);
        fs::write(out_dir.join(&sn), render_mouse_svg(m, invert_y)).map_err(|e| e.to_string())?;
        fs::write(out_dir.join(&cn), render_mouse_csv(m)).map_err(|e| e.to_string())?;
        saved.push(sn);
        saved.push(cn);
    }
    for (i, kb) in a.usb.keyboards.iter().enumerate() {
        let kn = format!("keyboard_{:02}.txt", i + 1);
        let txt = format!("=== REPLAYED ===\n{}\n\n=== RAW TYPED ===\n{}\n", kb.replayed_text, kb.raw_typed_text);
        fs::write(out_dir.join(&kn), txt).map_err(|e| e.to_string())?;
        saved.push(kn);
    }
    let req_all = ActionRequest::default();
    let full = JsonValue::obj(vec![
        ("triage", build_triage_json(a)),
        ("hunt", build_hunt_json(a, &req_all)),
    ]);
    fs::write(out_dir.join("report.json"), full.to_pretty_string()).map_err(|e| e.to_string())?;
    saved.push("report.json".to_string());
    Ok(saved)
}

pub fn clip_preview(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars.saturating_sub(3)).collect::<String>() + "..."
    }
}

pub fn clip_bytes(data: &[u8], max_bytes: usize) -> String {
    let mut s = String::with_capacity(data.len().min(max_bytes));
    for &b in data.iter().take(max_bytes) {
        if (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t') {
            s.push(b as char);
        } else {
            s.push('.');
        }
    }
    s
}
