//! Request parsing for the 5-action CTFer cli-json interface & dual-mode CLI.

use crate::json::{parse_json, JsonValue};
use crate::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PACKETS, DEFAULT_QUERY_LIMIT, DEFAULT_STREAM_LENGTH,
    MAX_OUTPUT_FILES, MAX_QUERY_LIMIT, MAX_STREAM_LENGTH, MIN_STREAM_LENGTH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Triage,
    Hunt,
    Decode,
    Stream,
    Carve,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::Triage => "triage",
            ActionKind::Hunt => "hunt",
            ActionKind::Decode => "decode",
            ActionKind::Stream => "stream",
            ActionKind::Carve => "carve",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntKind {
    All,
    Flags,
    Creds,
    Uploads,
    Sqli,
    Webshell,
    DnsExfil,
    IcmpCovert,
    HeaderCovert,
    Timing,
    Strings,
}

impl HuntKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HuntKind::All => "all",
            HuntKind::Flags => "flags",
            HuntKind::Creds => "creds",
            HuntKind::Uploads => "uploads",
            HuntKind::Sqli => "sqli",
            HuntKind::Webshell => "webshell",
            HuntKind::DnsExfil => "dns_exfil",
            HuntKind::IcmpCovert => "icmp_covert",
            HuntKind::HeaderCovert => "header_covert",
            HuntKind::Timing => "timing",
            HuntKind::Strings => "strings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeKind {
    UsbKeyboard,
    UsbMouse,
    Http,
    Dns,
    Icmp,
    FtpSmtp,
    PayloadChain,
}

impl DecodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DecodeKind::UsbKeyboard => "usb_keyboard",
            DecodeKind::UsbMouse => "usb_mouse",
            DecodeKind::Http => "http",
            DecodeKind::Dns => "dns",
            DecodeKind::Icmp => "icmp",
            DecodeKind::FtpSmtp => "ftp_smtp",
            DecodeKind::PayloadChain => "payload_chain",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamView {
    Utf8,
    Http,
    Hex,
    RawB64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Both,
    C2s,
    S2c,
}

#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub action: ActionKind,
    pub hunt_kind: HuntKind,
    pub decode_kind: DecodeKind,
    pub input_file: Option<String>,
    pub output_dir: Option<String>,
    pub outputs: Vec<String>,
    pub export: bool,
    pub stream_id: Option<String>,
    pub view: StreamView,
    pub direction: Direction,
    pub key: Option<String>,
    pub flag_pattern: Option<String>,
    pub query: Option<String>,
    pub invert_y: bool,
    pub limit: usize,
    pub offset: usize,
    pub length: usize,
    pub max_input_bytes: u64,
    pub max_packets: usize,
    pub emit_progress: bool,
    pub pretty: bool,
}

impl Default for ActionRequest {
    fn default() -> Self {
        Self {
            action: ActionKind::Triage,
            hunt_kind: HuntKind::All,
            decode_kind: DecodeKind::PayloadChain,
            input_file: None,
            output_dir: None,
            outputs: Vec::new(),
            export: false,
            stream_id: None,
            view: StreamView::Utf8,
            direction: Direction::Both,
            key: None,
            flag_pattern: None,
            query: None,
            invert_y: false,
            limit: DEFAULT_QUERY_LIMIT,
            offset: 0,
            length: DEFAULT_STREAM_LENGTH,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_packets: DEFAULT_MAX_PACKETS,
            emit_progress: true,
            pretty: false,
        }
    }
}

pub fn parse_hunt_kind(raw: &str) -> Result<HuntKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(HuntKind::All),
        "flags" | "flag" => Ok(HuntKind::Flags),
        "creds" | "cred" | "credentials" => Ok(HuntKind::Creds),
        "uploads" | "upload" => Ok(HuntKind::Uploads),
        "sqli" | "sql" | "blind_sqli" => Ok(HuntKind::Sqli),
        "webshell" | "shell" | "behinder" | "antsword" | "godzilla" => Ok(HuntKind::Webshell),
        "dns_exfil" | "dns" => Ok(HuntKind::DnsExfil),
        "icmp_covert" | "icmp" => Ok(HuntKind::IcmpCovert),
        "header_covert" | "header" | "ttl" => Ok(HuntKind::HeaderCovert),
        "timing" | "time" => Ok(HuntKind::Timing),
        "strings" | "str" => Ok(HuntKind::Strings),
        other => Err(format!("unknown hunt kind '{}'", other)),
    }
}

pub fn parse_decode_kind(raw: &str) -> Result<DecodeKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "usb_keyboard" | "usb" | "keyboard" | "kbd" => Ok(DecodeKind::UsbKeyboard),
        "usb_mouse" | "mouse" => Ok(DecodeKind::UsbMouse),
        "http" | "range" => Ok(DecodeKind::Http),
        "dns" => Ok(DecodeKind::Dns),
        "icmp" => Ok(DecodeKind::Icmp),
        "ftp_smtp" | "ftp" | "smtp" | "telnet" | "irc" => Ok(DecodeKind::FtpSmtp),
        "payload_chain" | "payload" | "chain" | "auto" => Ok(DecodeKind::PayloadChain),
        other => Err(format!("unknown decode kind '{}'", other)),
    }
}

pub fn parse_request_json(raw: &str) -> Result<ActionRequest, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ActionRequest::default());
    }
    let val = parse_json(trimmed).map_err(|e| format!("invalid JSON request: {}", e))?;
    if !matches!(val, JsonValue::Object(_)) {
        return Err("request root must be a JSON object".to_string());
    }
    let mut req = ActionRequest::default();

    if let Some(a) = val.get("action") {
        let s = a.as_str().ok_or("'action' must be a string")?;
        req.action = match s.trim().to_ascii_lowercase().as_str() {
            "triage" => ActionKind::Triage,
            "hunt" => ActionKind::Hunt,
            "decode" => ActionKind::Decode,
            "stream" => ActionKind::Stream,
            "carve" => ActionKind::Carve,
            other => return Err(format!("unknown action '{}': expected triage, hunt, decode, stream, or carve", other)),
        };
    }
    if let Some(k) = val.get("kind") {
        let s = k.as_str().ok_or("'kind' must be a string")?;
        match req.action {
            ActionKind::Hunt => req.hunt_kind = parse_hunt_kind(s)?,
            ActionKind::Decode => req.decode_kind = parse_decode_kind(s)?,
            _ => {
                if let Ok(hk) = parse_hunt_kind(s) {
                    req.hunt_kind = hk;
                } else if let Ok(dk) = parse_decode_kind(s) {
                    req.decode_kind = dk;
                }
            }
        }
    }
    if let Some(v) = val.get("input_file") {
        req.input_file = Some(v.as_str().ok_or("'input_file' must be a string")?.to_string());
    }
    if let Some(v) = val.get("output_dir") {
        req.output_dir = Some(v.as_str().ok_or("'output_dir' must be a string")?.to_string());
    }
    if let Some(v) = val.get("outputs") {
        let arr = v.as_array().ok_or("'outputs' must be an array")?;
        if arr.len() > MAX_OUTPUT_FILES {
            return Err(format!("'outputs' exceeds maxItems ({})", MAX_OUTPUT_FILES));
        }
        for it in arr {
            req.outputs.push(it.as_str().ok_or("'outputs' items must be strings")?.to_string());
        }
    }
    if let Some(v) = val.get("export") {
        req.export = v.as_bool().ok_or("'export' must be a boolean")?;
    }
    if let Some(v) = val.get("stream_id") {
        req.stream_id = Some(v.as_str().ok_or("'stream_id' must be a string")?.to_string());
    }
    if let Some(v) = val.get("view") {
        let s = v.as_str().ok_or("'view' must be a string")?.to_ascii_lowercase();
        req.view = match s.as_str() {
            "utf8" => StreamView::Utf8,
            "http" => StreamView::Http,
            "hex" => StreamView::Hex,
            "raw_b64" => StreamView::RawB64,
            other => return Err(format!("unknown view '{}'", other)),
        };
    }
    if let Some(v) = val.get("direction") {
        let s = v.as_str().ok_or("'direction' must be a string")?.to_ascii_lowercase();
        req.direction = match s.as_str() {
            "both" => Direction::Both,
            "c2s" => Direction::C2s,
            "s2c" => Direction::S2c,
            other => return Err(format!("unknown direction '{}'", other)),
        };
    }
    if let Some(v) = val.get("key").or_else(|| val.get("pass")) {
        req.key = Some(v.as_str().ok_or("'key'/'pass' must be a string")?.to_string());
    }
    if let Some(v) = val.get("flag_pattern") {
        req.flag_pattern = Some(v.as_str().ok_or("'flag_pattern' must be a string")?.to_string());
    }
    if let Some(v) = val.get("query") {
        req.query = Some(v.as_str().ok_or("'query' must be a string")?.to_string());
    }
    if let Some(v) = val.get("invert_y") {
        req.invert_y = v.as_bool().ok_or("'invert_y' must be a boolean")?;
    }
    if let Some(v) = val.get("limit") {
        req.limit = (v.as_u64().ok_or("'limit' must be an integer")? as usize).clamp(1, MAX_QUERY_LIMIT);
    }
    if let Some(v) = val.get("offset") {
        req.offset = v.as_u64().ok_or("'offset' must be an integer")? as usize;
    }
    if let Some(v) = val.get("length") {
        req.length = (v.as_u64().ok_or("'length' must be an integer")? as usize).clamp(MIN_STREAM_LENGTH, MAX_STREAM_LENGTH);
    }
    if let Some(v) = val.get("max_input_bytes") {
        let n = v.as_u64().ok_or("'max_input_bytes' must be an integer")?;
        if n == 0 || n > DEFAULT_MAX_INPUT_BYTES {
            return Err(format!("'max_input_bytes' must be in 1..={}", DEFAULT_MAX_INPUT_BYTES));
        }
        req.max_input_bytes = n;
    }
    if let Some(v) = val.get("max_packets") {
        let n = v.as_u64().ok_or("'max_packets' must be an integer")? as usize;
        if n == 0 || n > DEFAULT_MAX_PACKETS {
            return Err(format!("'max_packets' must be in 1..={}", DEFAULT_MAX_PACKETS));
        }
        req.max_packets = n;
    }
    Ok(req)
}
