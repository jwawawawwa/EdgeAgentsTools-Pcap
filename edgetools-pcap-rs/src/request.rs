//! Request parsing and validation for the 5-action AI-first cli-json interface.

use crate::json::{parse_json, JsonValue};
use crate::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_PACKETS, DEFAULT_QUERY_LIMIT, DEFAULT_STREAM_LENGTH,
    MAX_OUTPUT_FILES, MAX_QUERY_LIMIT, MAX_STREAM_LENGTH, MIN_STREAM_LENGTH,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Validate,
    Triage,
    Query,
    Stream,
    Extract,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::Validate => "validate",
            ActionKind::Triage => "triage",
            ActionKind::Query => "query",
            ActionKind::Stream => "stream",
            ActionKind::Extract => "extract",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryKind {
    Packets,
    Conversations,
    Dns,
    Http,
    Tls,
    Icmp,
    Credentials,
    Strings,
    Anomalies,
}

impl QueryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            QueryKind::Packets => "packets",
            QueryKind::Conversations => "conversations",
            QueryKind::Dns => "dns",
            QueryKind::Http => "http",
            QueryKind::Tls => "tls",
            QueryKind::Icmp => "icmp",
            QueryKind::Credentials => "credentials",
            QueryKind::Strings => "strings",
            QueryKind::Anomalies => "anomalies",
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
    pub kind: Option<QueryKind>,
    pub input_file: Option<String>,
    pub output_dir: Option<String>,
    pub outputs: Vec<String>,
    pub export: bool,
    pub stream_id: Option<String>,
    pub txn_id: Option<String>,
    pub source: Option<String>,
    pub view: StreamView,
    pub direction: Direction,
    pub query: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub proto: Option<String>,
    pub limit: usize,
    pub offset: usize,
    pub length: usize,
    pub max_input_bytes: u64,
    pub max_packets: usize,
    pub pretty: bool,
}

impl Default for ActionRequest {
    fn default() -> Self {
        Self {
            action: ActionKind::Triage,
            kind: None,
            input_file: None,
            output_dir: None,
            outputs: Vec::new(),
            export: false,
            stream_id: None,
            txn_id: None,
            source: None,
            view: StreamView::Utf8,
            direction: Direction::Both,
            query: None,
            host: None,
            port: None,
            proto: None,
            limit: DEFAULT_QUERY_LIMIT,
            offset: 0,
            length: DEFAULT_STREAM_LENGTH,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_packets: DEFAULT_MAX_PACKETS,
            pretty: false,
        }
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

    let dry_run = val.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(a) = val.get("action") {
        let s = a.as_str().ok_or_else(|| "'action' must be a string".to_string())?;
        req.action = match s.trim().to_ascii_lowercase().as_str() {
            "validate" => ActionKind::Validate,
            "triage" => ActionKind::Triage,
            "query" => ActionKind::Query,
            "stream" => ActionKind::Stream,
            "extract" => ActionKind::Extract,
            other => {
                return Err(format!(
                    "unknown action '{}': expected validate, triage, query, stream, or extract",
                    other
                ));
            }
        };
    }
    if dry_run {
        req.action = ActionKind::Validate;
    }

    if let Some(k) = val.get("kind") {
        let s = k.as_str().ok_or_else(|| "'kind' must be a string".to_string())?;
        req.kind = Some(match s.trim().to_ascii_lowercase().as_str() {
            "packets" => QueryKind::Packets,
            "conversations" => QueryKind::Conversations,
            "dns" => QueryKind::Dns,
            "http" => QueryKind::Http,
            "tls" => QueryKind::Tls,
            "icmp" => QueryKind::Icmp,
            "credentials" => QueryKind::Credentials,
            "strings" => QueryKind::Strings,
            "anomalies" => QueryKind::Anomalies,
            other => {
                return Err(format!(
                    "unknown kind '{}': expected packets, conversations, dns, http, tls, icmp, credentials, strings, or anomalies",
                    other
                ));
            }
        });
    }

    if let Some(v) = val.get("input_file") {
        req.input_file = Some(v.as_str().ok_or("'input_file' must be a string")?.to_string());
    }
    if let Some(v) = val.get("output_dir") {
        req.output_dir = Some(v.as_str().ok_or("'output_dir' must be a string")?.to_string());
    }
    if let Some(v) = val.get("outputs") {
        let arr = v.as_array().ok_or("'outputs' must be an array of strings")?;
        if arr.len() > MAX_OUTPUT_FILES {
            return Err(format!("'outputs' exceeds maxItems ({})", MAX_OUTPUT_FILES));
        }
        for item in arr {
            req.outputs.push(item.as_str().ok_or("'outputs' items must be strings")?.to_string());
        }
    }
    if let Some(v) = val.get("export") {
        req.export = v.as_bool().ok_or("'export' must be a boolean")?;
    }
    if let Some(v) = val.get("stream_id") {
        req.stream_id = Some(v.as_str().ok_or("'stream_id' must be a string")?.to_string());
    }
    if let Some(v) = val.get("txn_id") {
        req.txn_id = Some(v.as_str().ok_or("'txn_id' must be a string")?.to_string());
    }
    if let Some(v) = val.get("source") {
        let s = v.as_str().ok_or("'source' must be a string")?.to_ascii_lowercase();
        if !matches!(s.as_str(), "all" | "http" | "stream" | "carve") {
            return Err(format!("unknown source '{}': expected all, http, stream, or carve", s));
        }
        req.source = Some(s);
    }
    if let Some(v) = val.get("view") {
        let s = v.as_str().ok_or("'view' must be a string")?.to_ascii_lowercase();
        req.view = match s.as_str() {
            "utf8" => StreamView::Utf8,
            "http" => StreamView::Http,
            "hex" => StreamView::Hex,
            "raw_b64" => StreamView::RawB64,
            other => return Err(format!("unknown view '{}': expected utf8, http, hex, or raw_b64", other)),
        };
    }
    if let Some(v) = val.get("direction") {
        let s = v.as_str().ok_or("'direction' must be a string")?.to_ascii_lowercase();
        req.direction = match s.as_str() {
            "both" => Direction::Both,
            "c2s" => Direction::C2s,
            "s2c" => Direction::S2c,
            other => return Err(format!("unknown direction '{}': expected both, c2s, or s2c", other)),
        };
    }
    if let Some(v) = val.get("query") {
        req.query = Some(v.as_str().ok_or("'query' must be a string")?.to_string());
    }
    if let Some(v) = val.get("host") {
        req.host = Some(v.as_str().ok_or("'host' must be a string")?.to_string());
    }
    if let Some(v) = val.get("proto") {
        req.proto = Some(v.as_str().ok_or("'proto' must be a string")?.to_string());
    }
    if let Some(v) = val.get("port") {
        let p = v.as_u64().ok_or("'port' must be an integer")?;
        if p == 0 || p > 65535 {
            return Err("'port' must be between 1 and 65535".to_string());
        }
        req.port = Some(p as u16);
    }
    if let Some(v) = val.get("limit") {
        let n = v.as_u64().ok_or("'limit' must be an integer")? as usize;
        req.limit = n.clamp(1, MAX_QUERY_LIMIT);
    }
    if let Some(v) = val.get("offset") {
        req.offset = v.as_u64().ok_or("'offset' must be an integer")? as usize;
    }
    if let Some(v) = val.get("length") {
        let n = v.as_u64().ok_or("'length' must be an integer")? as usize;
        req.length = n.clamp(MIN_STREAM_LENGTH, MAX_STREAM_LENGTH);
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
