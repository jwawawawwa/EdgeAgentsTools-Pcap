//! 5-action deterministic execution engine with <=16 KiB stdout budget enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::json::JsonValue;
use crate::net::{analyze_network, format_tcp_flags, L4Info, NetworkAnalysis, StreamData};
use crate::pcap::{link_type_name, parse_capture};
use crate::progress::ProgressReporter;
use crate::protocols::{analyze_protocols, ascii_preview, ProtocolReport};
use crate::request::{ActionKind, ActionRequest, Direction, QueryKind, StreamView};
use crate::sandbox::{
    resolve_input_path, resolve_output_dir, write_flat_artifact, ArtifactInfo,
};
use crate::sha256::sha256_hex;
use crate::{MAX_OUTPUT_FILES, MAX_STDOUT_BYTES, SCHEMA_VERSION, TOOL_ID, TOOL_VERSION};

pub fn build_rejected_envelope(action: Option<&str>, code: &str, message: &str) -> JsonValue {
    let mut msg = message.to_string();
    let mut truncated = false;
    if msg.chars().count() > 4096 {
        msg = msg.chars().take(4093).collect::<String>() + "...";
        truncated = true;
    }
    let mut env = make_rejected_obj(action, code, &msg, None, truncated, 0);
    for _ in 0..3 {
        let len = env.to_compact_string().len() as u64;
        set_budget_field(&mut env, "bytes", JsonValue::Uint(len));
    }
    env
}

fn build_rejected_with_issues(
    action: &str,
    code: &str,
    message: &str,
    issues: Vec<JsonValue>,
) -> JsonValue {
    let mut env = make_rejected_obj(action.into(), code, message, Some(issues), false, 0);
    for _ in 0..3 {
        let len = env.to_compact_string().len() as u64;
        set_budget_field(&mut env, "bytes", JsonValue::Uint(len));
    }
    env
}

fn make_rejected_obj(
    action: Option<&str>,
    code: &str,
    message: &str,
    issues: Option<Vec<JsonValue>>,
    truncated: bool,
    bytes: u64,
) -> JsonValue {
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
            ("message", JsonValue::str_val(message)),
        ]),
    ));
    if let Some(list) = issues {
        entries.push(("issueCount", JsonValue::Uint(list.len() as u64)));
        entries.push(("issues", JsonValue::Array(list)));
    }
    entries.push((
        "budget",
        JsonValue::obj(vec![
            ("truncated", JsonValue::Bool(truncated)),
            ("bytes", JsonValue::Uint(bytes)),
            ("limit", JsonValue::Uint(MAX_STDOUT_BYTES as u64)),
        ]),
    ));
    JsonValue::obj(entries)
}

fn artifact_to_json(a: &ArtifactInfo) -> JsonValue {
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
) -> JsonValue {
    let mut env = JsonValue::obj(vec![
        ("schemaVersion", JsonValue::str_val(SCHEMA_VERSION)),
        ("tool", JsonValue::str_val(TOOL_ID)),
        ("version", JsonValue::str_val(TOOL_VERSION)),
        ("action", JsonValue::str_val(action)),
        ("status", JsonValue::str_val("succeeded")),
        ("result", result),
        (
            "artifacts",
            JsonValue::Array(artifacts.iter().map(artifact_to_json).collect()),
        ),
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
    if env.to_compact_string().len() <= MAX_STDOUT_BYTES {
        return env;
    }

    // Write overflow full JSON if an output directory is mounted/available.
    let overflow_name = format!("{}_full.json", action);
    let mut overflow_written = false;
    if let Some(dir) = out_dir {
        if artifacts.len() < MAX_OUTPUT_FILES {
            let full_bytes = env.to_compact_string().into_bytes();
            if let Ok(info) = write_flat_artifact(dir, &overflow_name, "json", &full_bytes, artifacts.len()) {
                artifacts.push(info);
                set_obj_field(
                    &mut env,
                    "artifacts",
                    JsonValue::Array(artifacts.iter().map(artifact_to_json).collect()),
                );
                overflow_written = true;
            }
        }
    }

    set_budget_field(&mut env, "truncated", JsonValue::Bool(true));
    if overflow_written {
        set_budget_field(&mut env, "overflowFile", JsonValue::str_val(&overflow_name));
    }

    for _ in 0..128 {
        let cur = recompute_budget_bytes(&mut env);
        if cur <= MAX_STDOUT_BYTES {
            break;
        }
        let mut path = Vec::new();
        let mut best: Option<(Vec<String>, usize, usize)> = None;
        if let Some(res_val) = env.get("result") {
            find_largest_array(res_val, &mut path, &mut best);
        }
        if let Some((bpath, _, _)) = best {
            if let Some(res_mut) = get_obj_field_mut(&mut env, "result") {
                if shrink_array(res_mut, &bpath, cur, MAX_STDOUT_BYTES) {
                    continue;
                }
            }
        }
        if let Some(res_mut) = get_obj_field_mut(&mut env, "result") {
            if clip_strings(res_mut, 256) {
                continue;
            }
        }
        break;
    }

    let final_len = recompute_budget_bytes(&mut env);
    if final_len > MAX_STDOUT_BYTES {
        if let Some(res_mut) = get_obj_field_mut(&mut env, "result") {
            clip_strings(res_mut, 96);
        }
        recompute_budget_bytes(&mut env);
    }
    env
}

fn set_obj_field(obj: &mut JsonValue, key: &str, val: JsonValue) {
    if let JsonValue::Object(ref mut entries) = obj {
        if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
            *slot = val;
        } else {
            entries.push((key.to_string(), val));
        }
    }
}

fn get_obj_field_mut<'a>(obj: &'a mut JsonValue, key: &str) -> Option<&'a mut JsonValue> {
    match obj {
        JsonValue::Object(entries) => entries.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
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
        let len = root.to_compact_string().len();
        set_budget_field(root, "bytes", JsonValue::Uint(len as u64));
    }
    root.to_compact_string().len()
}

fn find_largest_array(
    val: &JsonValue,
    path: &mut Vec<String>,
    best: &mut Option<(Vec<String>, usize, usize)>,
) {
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                path.push(k.clone());
                find_largest_array(v, path, best);
                path.pop();
            }
        }
        JsonValue::Array(arr) if !arr.is_empty() => {
            let bytes = val.to_compact_string().len();
            let take = match best {
                None => true,
                Some((_, best_bytes, best_len)) => {
                    (arr.len() > 1 && *best_len <= 1)
                        || (bytes > *best_bytes && (arr.len() > 1 || *best_len <= 1))
                }
            };
            if take {
                *best = Some((path.clone(), bytes, arr.len()));
            }
        }
        _ => {}
    }
}

fn shrink_array(root: &mut JsonValue, path: &[String], cur_len: usize, cap: usize) -> bool {
    let mut cur = root;
    for seg in path {
        let Some(next) = get_obj_field_mut(cur, seg) else {
            return false;
        };
        cur = next;
    }
    if let JsonValue::Array(ref mut arr) = cur {
        if arr.is_empty() {
            return false;
        }
        if arr.len() > 1 {
            let ratio = (cur_len.saturating_sub(cap)) as f64 / (cur_len.max(1) as f64);
            let keep = (1.0 - ratio).clamp(0.25, 0.75);
            let mut new_len = ((arr.len() as f64) * keep).floor() as usize;
            if new_len >= arr.len() {
                new_len = arr.len() - 1;
            }
            arr.truncate(new_len.max(if ratio > 0.85 { 0 } else { 1 }));
            return true;
        }
        if clip_strings(&mut arr[0], 160) {
            return true;
        }
        arr.clear();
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
        JsonValue::Array(arr) => {
            for item in arr {
                changed |= clip_strings(item, max_chars);
            }
        }
        JsonValue::Object(entries) => {
            for (_, v) in entries {
                changed |= clip_strings(v, max_chars);
            }
        }
        _ => {}
    }
    changed
}

pub fn dispatch(req: &ActionRequest) -> Result<JsonValue, JsonValue> {
    let act_str = req.action.as_str();
    let progress = ProgressReporter::new(true);
    progress.emit("input", 5, "Resolving capture input path");

    let input_path = resolve_input_path(req.input_file.as_deref())
        .map_err(|e| build_rejected_envelope(Some(act_str), e.code, &e.message))?;

    let meta = fs::metadata(&input_path).map_err(|e| {
        build_rejected_envelope(
            Some(act_str),
            "FILE_NOT_FOUND",
            &format!("failed reading file metadata: {}", e),
        )
    })?;
    if meta.len() > req.max_input_bytes {
        return Err(build_rejected_envelope(
            Some(act_str),
            "FILE_TOO_LARGE",
            &format!(
                "input size {} bytes exceeds limit {} bytes",
                meta.len(),
                req.max_input_bytes
            ),
        ));
    }

    let raw_bytes = fs::read(&input_path).map_err(|e| {
        build_rejected_envelope(Some(act_str), "FILE_NOT_FOUND", &format!("failed reading input: {}", e))
    })?;
    let file_sha256 = format!("sha256:{}", sha256_hex(&raw_bytes));
    let file_name = input_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "capture.pcap".to_string());

    progress.emit("parse", 25, "Parsing PCAP/PCAPNG packets");
    let capture = match parse_capture(&raw_bytes, req.max_packets) {
        Ok(c) => c,
        Err(e) => {
            if req.action == ActionKind::Validate {
                let issue = JsonValue::obj(vec![
                    ("code", JsonValue::str_val(e.code)),
                    ("message", JsonValue::str_val(&e.message)),
                ]);
                return Err(build_rejected_with_issues(act_str, e.code, &e.message, vec![issue]));
            }
            return Err(build_rejected_envelope(Some(act_str), e.code, &e.message));
        }
    };

    if req.action == ActionKind::Validate {
        progress.emit("done", 100, "Validation finished");
        let mut issues = Vec::new();
        if capture.malformed_packets > 0 {
            issues.push(JsonValue::obj(vec![
                ("severity", JsonValue::str_val("warning")),
                (
                    "message",
                    JsonValue::str_val(format!("{} malformed packet/block record(s) skipped", capture.malformed_packets)),
                ),
            ]));
        }
        if let Some(off) = capture.truncated_at_byte {
            issues.push(JsonValue::obj(vec![
                ("severity", JsonValue::str_val("warning")),
                (
                    "message",
                    JsonValue::str_val(format!("capture truncated at byte offset {}", off)),
                ),
            ]));
        }
        if capture.limit_hit {
            issues.push(JsonValue::obj(vec![
                ("severity", JsonValue::str_val("warning")),
                (
                    "message",
                    JsonValue::str_val(format!("packet limit ({}) reached", req.max_packets)),
                ),
            ]));
        }
        let result = JsonValue::obj(vec![
            ("valid", JsonValue::Bool(true)),
            ("file", JsonValue::str_val(&file_name)),
            ("sizeBytes", JsonValue::Uint(raw_bytes.len() as u64)),
            ("sha256", JsonValue::str_val(&file_sha256)),
            ("format", JsonValue::str_val(capture.format.as_str())),
            (
                "linkTypes",
                JsonValue::Array(
                    capture
                        .link_types
                        .iter()
                        .map(|&lt| {
                            JsonValue::obj(vec![
                                ("id", JsonValue::Uint(lt as u64)),
                                ("name", JsonValue::str_val(link_type_name(lt))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("packetCount", JsonValue::Uint(capture.packets.len() as u64)),
            ("malformedPackets", JsonValue::Uint(capture.malformed_packets as u64)),
            (
                "truncatedAtByte",
                capture
                    .truncated_at_byte
                    .map(JsonValue::Uint)
                    .unwrap_or(JsonValue::Null),
            ),
            ("limitHit", JsonValue::Bool(capture.limit_hit)),
            ("issueCount", JsonValue::Uint(issues.len() as u64)),
            ("issues", JsonValue::Array(issues)),
        ]);
        return Ok(build_success_envelope(act_str, result, Vec::new(), None));
    }

    progress.emit("reassemble", 50, "Decoding L2-L4 and reassembling streams");
    let net = analyze_network(&capture.packets);

    progress.emit("protocols", 75, "Analyzing HTTP, DNS, TLS, credentials, and objects");
    let proto = analyze_protocols(&net, capture.malformed_packets, capture.truncated_at_byte);

    let want_write = req.action == ActionKind::Extract && (!req.outputs.is_empty() || req.export);
    let out_dir = resolve_output_dir(req.output_dir.as_deref(), want_write)
        .map_err(|e| build_rejected_envelope(Some(act_str), e.code, &e.message))?;

    let (result, artifacts) = match req.action {
        ActionKind::Validate => unreachable!(),
        ActionKind::Triage => (
            build_triage(&file_name, raw_bytes.len() as u64, &file_sha256, capture.format.as_str(), &capture.link_types, capture.malformed_packets, capture.truncated_at_byte, &net, &proto),
            Vec::new(),
        ),
        ActionKind::Query => (build_query(req, &net, &proto), Vec::new()),
        ActionKind::Stream => (
            build_stream(req, &net, &proto)
                .map_err(|msg| build_rejected_envelope(Some(act_str), "NOT_FOUND", &msg))?,
            Vec::new(),
        ),
        ActionKind::Extract => build_extract(req, &proto, out_dir.as_deref())
            .map_err(|(code, msg)| build_rejected_envelope(Some(act_str), code, &msg))?,
    };

    progress.emit("done", 100, "Completed analysis");
    Ok(build_success_envelope(act_str, result, artifacts, out_dir.as_deref()))
}

#[allow(clippy::too_many_arguments)]
fn build_triage(
    file_name: &str,
    size_bytes: u64,
    sha256: &str,
    format: &str,
    link_types: &[u32],
    malformed: usize,
    truncated_at: Option<u64>,
    net: &NetworkAnalysis,
    proto: &ProtocolReport,
) -> JsonValue {
    let mut proto_map = BTreeMap::new();
    for (k, &v) in &net.protocol_counts {
        proto_map.insert(k.clone(), JsonValue::Uint(v as u64));
    }
    if !proto.http_txns.is_empty() {
        proto_map.insert("HTTP".to_string(), JsonValue::Uint(proto.http_txns.len() as u64));
    }
    if !proto.dns_records.is_empty() {
        proto_map.insert("DNS".to_string(), JsonValue::Uint(proto.dns_records.len() as u64));
    }
    if !proto.tls_hellos.is_empty() {
        proto_map.insert("TLS_ClientHello".to_string(), JsonValue::Uint(proto.tls_hellos.len() as u64));
    }

    let mut convs: Vec<&StreamData> = net.streams.iter().collect();
    convs.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then_with(|| a.id.cmp(&b.id)));
    let top_convs: Vec<JsonValue> = convs
        .into_iter()
        .take(12)
        .map(|s| {
            let preview_src = if !s.c2s.is_empty() { &s.c2s } else { &s.s2c };
            JsonValue::obj(vec![
                ("streamId", JsonValue::str_val(&s.id)),
                ("proto", JsonValue::str_val(s.proto.as_str())),
                (
                    "client",
                    JsonValue::str_val(format!("{}:{}", s.client_ip, s.client_port)),
                ),
                (
                    "server",
                    JsonValue::str_val(format!("{}:{}", s.server_ip, s.server_port)),
                ),
                ("packets", JsonValue::Uint(s.packet_count as u64)),
                ("bytes", JsonValue::Uint(s.total_bytes as u64)),
                ("c2sBytes", JsonValue::Uint(s.c2s.len() as u64)),
                ("s2cBytes", JsonValue::Uint(s.s2c.len() as u64)),
                ("preview", JsonValue::str_val(ascii_preview(preview_src, 48))),
            ])
        })
        .collect();

    let mut host_counts: BTreeMap<String, usize> = BTreeMap::new();
    for tx in &proto.http_txns {
        *host_counts.entry(tx.host.clone()).or_insert(0) += 1;
    }
    let http_hosts: Vec<JsonValue> = host_counts
        .into_iter()
        .take(10)
        .map(|(h, c)| JsonValue::obj(vec![("host", JsonValue::str_val(h)), ("count", JsonValue::Uint(c as u64))]))
        .collect();

    let mut dns_names: BTreeMap<String, usize> = BTreeMap::new();
    for d in &proto.dns_records {
        if !d.is_response {
            *dns_names.entry(d.qname.clone()).or_insert(0) += 1;
        }
    }
    let top_dns: Vec<JsonValue> = dns_names
        .into_iter()
        .take(10)
        .map(|(q, c)| JsonValue::obj(vec![("qname", JsonValue::str_val(q)), ("count", JsonValue::Uint(c as u64))]))
        .collect();

    let tls_snis: Vec<JsonValue> = proto
        .tls_hellos
        .iter()
        .take(10)
        .map(|t| {
            JsonValue::obj(vec![
                ("packetIndex", JsonValue::Uint(t.packet_index as u64)),
                (
                    "sni",
                    t.sni.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null),
                ),
                ("ja3", JsonValue::str_val(&t.ja3_md5)),
            ])
        })
        .collect();

    let anomalies: Vec<JsonValue> = proto
        .anomalies
        .iter()
        .take(16)
        .map(|a| {
            JsonValue::obj(vec![
                ("kind", JsonValue::str_val(&a.kind)),
                ("severity", JsonValue::str_val(a.severity)),
                ("anchor", JsonValue::str_val(&a.anchor)),
                ("value", JsonValue::str_val(&a.value)),
            ])
        })
        .collect();

    let span_ms = net.last_ts_ns.saturating_sub(net.first_ts_ns) / 1_000_000;

    JsonValue::obj(vec![
        (
            "file",
            JsonValue::obj(vec![
                ("name", JsonValue::str_val(file_name)),
                ("sizeBytes", JsonValue::Uint(size_bytes)),
                ("sha256", JsonValue::str_val(sha256)),
                ("format", JsonValue::str_val(format)),
                (
                    "linkTypes",
                    JsonValue::Array(
                        link_types
                            .iter()
                            .map(|&lt| JsonValue::str_val(link_type_name(lt)))
                            .collect(),
                    ),
                ),
                ("packetCount", JsonValue::Uint(net.packets.len() as u64)),
                ("streamCount", JsonValue::Uint(net.streams.len() as u64)),
                ("totalBytes", JsonValue::Uint(net.total_bytes)),
                ("captureSpanMs", JsonValue::Uint(span_ms)),
                ("malformedPackets", JsonValue::Uint(malformed as u64)),
                (
                    "truncatedAtByte",
                    truncated_at.map(JsonValue::Uint).unwrap_or(JsonValue::Null),
                ),
            ]),
        ),
        ("protocols", JsonValue::btree_obj(proto_map)),
        ("topConversations", JsonValue::Array(top_convs)),
        (
            "httpSummary",
            JsonValue::obj(vec![
                ("txnCount", JsonValue::Uint(proto.http_txns.len() as u64)),
                ("hosts", JsonValue::Array(http_hosts)),
            ]),
        ),
        (
            "dnsSummary",
            JsonValue::obj(vec![
                ("recordCount", JsonValue::Uint(proto.dns_records.len() as u64)),
                ("queries", JsonValue::Array(top_dns)),
            ]),
        ),
        (
            "tlsSummary",
            JsonValue::obj(vec![
                ("clientHelloCount", JsonValue::Uint(proto.tls_hellos.len() as u64)),
                ("samples", JsonValue::Array(tls_snis)),
            ]),
        ),
        ("credentialCount", JsonValue::Uint(proto.credentials.len() as u64)),
        ("extractableCount", JsonValue::Uint(proto.objects.len() as u64)),
        ("anomalies", JsonValue::Array(anomalies)),
    ])
}

fn match_sub(hay: &str, needle: &Option<String>) -> bool {
    match needle {
        None => true,
        Some(n) if n.is_empty() => true,
        Some(n) => hay.to_ascii_lowercase().contains(&n.to_ascii_lowercase()),
    }
}

fn build_query(req: &ActionRequest, net: &NetworkAnalysis, proto: &ProtocolReport) -> JsonValue {
    let kind = req.kind.unwrap_or(QueryKind::Conversations);
    let all_items: Vec<JsonValue> = match kind {
        QueryKind::Packets => net
            .packets
            .iter()
            .filter(|p| {
                if !match_sub(&p.src_ip, &req.host) && !match_sub(&p.dst_ip, &req.host) {
                    return false;
                }
                if let Some(port) = req.port {
                    let ok = match p.l4 {
                        L4Info::Tcp { src_port, dst_port, .. }
                        | L4Info::Udp { src_port, dst_port, .. } => {
                            src_port == port || dst_port == port
                        }
                        _ => false,
                    };
                    if !ok {
                        return false;
                    }
                }
                let p_name = match p.l4 {
                    L4Info::Tcp { .. } => "tcp",
                    L4Info::Udp { .. } => "udp",
                    L4Info::Icmp { is_v6, .. } => if is_v6 { "icmpv6" } else { "icmp" },
                    L4Info::Arp { .. } => "arp",
                    L4Info::Other { .. } => "other",
                };
                if let Some(ref want) = req.proto {
                    if !p_name.eq_ignore_ascii_case(want) {
                        return false;
                    }
                }
                if let Some(ref q) = req.query {
                    let prev = ascii_preview(&p.payload, 128);
                    if !match_sub(&prev, &Some(q.clone())) && !match_sub(&p.src_ip, &Some(q.clone())) && !match_sub(&p.dst_ip, &Some(q.clone())) {
                        return false;
                    }
                }
                true
            })
            .map(|p| {
                let (proto_s, info) = match &p.l4 {
                    L4Info::Tcp { src_port, dst_port, seq, flags, payload_len, .. } => (
                        "tcp",
                        format!("{}->{} [{}] seq={} len={}", src_port, dst_port, format_tcp_flags(*flags), seq, payload_len),
                    ),
                    L4Info::Udp { src_port, dst_port, payload_len, .. } => (
                        "udp",
                        format!("{}->{} len={}", src_port, dst_port, payload_len),
                    ),
                    L4Info::Icmp { is_v6, icmp_type, code, seq, payload_len, .. } => (
                        if *is_v6 { "icmpv6" } else { "icmp" },
                        format!("type={} code={} seq={} len={}", icmp_type, code, seq, payload_len),
                    ),
                    L4Info::Arp { op, sender_ip, target_ip } => (
                        "arp",
                        format!("op={} {}->{}", op, sender_ip, target_ip),
                    ),
                    L4Info::Other { ip_proto, payload_len, .. } => (
                        "other",
                        format!("ipProto={} len={}", ip_proto, payload_len),
                    ),
                };
                JsonValue::obj(vec![
                    ("packetIndex", JsonValue::Uint(p.index as u64)),
                    ("relMs", JsonValue::Uint(p.ts_ns.saturating_sub(net.first_ts_ns) / 1_000_000)),
                    ("proto", JsonValue::str_val(proto_s)),
                    ("src", JsonValue::str_val(&p.src_ip)),
                    ("dst", JsonValue::str_val(&p.dst_ip)),
                    ("ttl", JsonValue::Uint(p.ttl as u64)),
                    ("info", JsonValue::str_val(info)),
                    (
                        "streamId",
                        p.stream_id.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null),
                    ),
                ])
            })
            .collect(),
        QueryKind::Conversations => net
            .streams
            .iter()
            .filter(|s| {
                if let Some(ref want) = req.proto {
                    if !s.proto.as_str().eq_ignore_ascii_case(want) {
                        return false;
                    }
                }
                if let Some(port) = req.port {
                    if s.client_port != port && s.server_port != port {
                        return false;
                    }
                }
                if let Some(ref h) = req.host {
                    if !match_sub(&s.client_ip, &Some(h.clone())) && !match_sub(&s.server_ip, &Some(h.clone())) {
                        return false;
                    }
                }
                if let Some(ref q) = req.query {
                    let prev = ascii_preview(&s.c2s, 128);
                    let prev2 = ascii_preview(&s.s2c, 128);
                    if !match_sub(&s.id, &Some(q.clone())) && !match_sub(&prev, &Some(q.clone())) && !match_sub(&prev2, &Some(q.clone())) {
                        return false;
                    }
                }
                true
            })
            .map(|s| {
                JsonValue::obj(vec![
                    ("streamId", JsonValue::str_val(&s.id)),
                    ("proto", JsonValue::str_val(s.proto.as_str())),
                    ("client", JsonValue::str_val(format!("{}:{}", s.client_ip, s.client_port))),
                    ("server", JsonValue::str_val(format!("{}:{}", s.server_ip, s.server_port))),
                    ("packets", JsonValue::Uint(s.packet_count as u64)),
                    ("c2sBytes", JsonValue::Uint(s.c2s.len() as u64)),
                    ("s2cBytes", JsonValue::Uint(s.s2c.len() as u64)),
                    ("retrans", JsonValue::Uint(s.retransmissions as u64)),
                    ("firstPkt", JsonValue::Uint(s.first_pkt as u64)),
                    ("lastPkt", JsonValue::Uint(s.last_pkt as u64)),
                ])
            })
            .collect(),
        QueryKind::Dns => proto
            .dns_records
            .iter()
            .filter(|d| match_sub(&d.qname, &req.host) && match_sub(&d.qname, &req.query))
            .map(|d| {
                JsonValue::obj(vec![
                    ("packetIndex", JsonValue::Uint(d.packet_index as u64)),
                    ("txId", JsonValue::Uint(d.tx_id as u64)),
                    ("kind", JsonValue::str_val(if d.is_response { "response" } else { "query" })),
                    ("qname", JsonValue::str_val(&d.qname)),
                    ("qtype", JsonValue::str_val(&d.qtype)),
                    ("rcode", JsonValue::Uint(d.rcode as u64)),
                    ("answers", JsonValue::Array(d.answers.iter().map(JsonValue::str_val).collect())),
                    ("maxLabelLen", JsonValue::Uint(d.max_label_len as u64)),
                    ("entropy", JsonValue::Float(d.subdomain_entropy)),
                ])
            })
            .collect(),
        QueryKind::Http => proto
            .http_txns
            .iter()
            .filter(|t| {
                match_sub(&t.host, &req.host)
                    && (match_sub(&t.path, &req.query)
                        || match_sub(&t.host, &req.query)
                        || match_sub(&String::from_utf8_lossy(&t.req_body), &req.query)
                        || match_sub(&String::from_utf8_lossy(&t.res_body), &req.query))
            })
            .map(|t| {
                JsonValue::obj(vec![
                    ("txnId", JsonValue::str_val(&t.txn_id)),
                    ("streamId", JsonValue::str_val(&t.stream_id)),
                    ("method", JsonValue::str_val(&t.method)),
                    ("host", JsonValue::str_val(&t.host)),
                    ("path", JsonValue::str_val(&t.path)),
                    ("status", JsonValue::Uint(t.status as u64)),
                    ("reqBytes", JsonValue::Uint(t.req_body.len() as u64)),
                    ("resBytes", JsonValue::Uint(t.res_body.len() as u64)),
                    ("resDecompressed", JsonValue::Bool(t.res_decompressed)),
                    ("uploadCount", JsonValue::Uint(t.uploads.len() as u64)),
                ])
            })
            .collect(),
        QueryKind::Tls => proto
            .tls_hellos
            .iter()
            .filter(|t| {
                match_sub(t.sni.as_deref().unwrap_or(""), &req.host)
                    && (match_sub(t.sni.as_deref().unwrap_or(""), &req.query) || match_sub(&t.ja3_md5, &req.query))
            })
            .map(|t| {
                JsonValue::obj(vec![
                    ("packetIndex", JsonValue::Uint(t.packet_index as u64)),
                    (
                        "streamId",
                        t.stream_id.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null),
                    ),
                    ("src", JsonValue::str_val(&t.src_ip)),
                    ("dst", JsonValue::str_val(format!("{}:{}", t.dst_ip, t.dst_port))),
                    ("version", JsonValue::str_val(format!("0x{:04x}", t.client_version))),
                    (
                        "sni",
                        t.sni.as_deref().map(JsonValue::str_val).unwrap_or(JsonValue::Null),
                    ),
                    ("alpn", JsonValue::Array(t.alpn.iter().map(JsonValue::str_val).collect())),
                    ("ja3", JsonValue::str_val(&t.ja3_md5)),
                ])
            })
            .collect(),
        QueryKind::Icmp => net
            .packets
            .iter()
            .filter_map(|p| match &p.l4 {
                L4Info::Icmp { is_v6, icmp_type, code, ident, seq, .. } => {
                    let prev = ascii_preview(&p.payload, 64);
                    if !match_sub(&prev, &req.query) && !match_sub(&p.src_ip, &req.host) && !match_sub(&p.dst_ip, &req.host) {
                        return None;
                    }
                    Some(JsonValue::obj(vec![
                        ("packetIndex", JsonValue::Uint(p.index as u64)),
                        ("proto", JsonValue::str_val(if *is_v6 { "icmpv6" } else { "icmp" })),
                        ("src", JsonValue::str_val(&p.src_ip)),
                        ("dst", JsonValue::str_val(&p.dst_ip)),
                        ("type", JsonValue::Uint(*icmp_type as u64)),
                        ("code", JsonValue::Uint(*code as u64)),
                        ("id", JsonValue::Uint(*ident as u64)),
                        ("seq", JsonValue::Uint(*seq as u64)),
                        ("payloadLen", JsonValue::Uint(p.payload.len() as u64)),
                        ("preview", JsonValue::str_val(prev)),
                    ]))
                }
                _ => None,
            })
            .collect(),
        QueryKind::Credentials => proto
            .credentials
            .iter()
            .filter(|c| match_sub(&c.username, &req.query) || match_sub(&c.secret, &req.query) || match_sub(&c.protocol, &req.query))
            .map(|c| {
                JsonValue::obj(vec![
                    ("protocol", JsonValue::str_val(&c.protocol)),
                    ("streamId", JsonValue::str_val(&c.stream_id)),
                    ("kind", JsonValue::str_val(&c.kind)),
                    ("username", JsonValue::str_val(&c.username)),
                    ("secret", JsonValue::str_val(&c.secret)),
                    ("detail", JsonValue::str_val(&c.detail)),
                ])
            })
            .collect(),
        QueryKind::Strings => proto
            .strings
            .iter()
            .filter(|s| match_sub(&s.text, &req.query))
            .map(|s| {
                JsonValue::obj(vec![
                    ("streamId", JsonValue::str_val(&s.stream_id)),
                    ("direction", JsonValue::str_val(s.direction)),
                    ("offset", JsonValue::Uint(s.offset as u64)),
                    ("text", JsonValue::str_val(&s.text)),
                ])
            })
            .collect(),
        QueryKind::Anomalies => proto
            .anomalies
            .iter()
            .filter(|a| match_sub(&a.kind, &req.query) || match_sub(&a.value, &req.query))
            .map(|a| {
                JsonValue::obj(vec![
                    ("kind", JsonValue::str_val(&a.kind)),
                    ("severity", JsonValue::str_val(a.severity)),
                    ("anchor", JsonValue::str_val(&a.anchor)),
                    ("value", JsonValue::str_val(&a.value)),
                ])
            })
            .collect(),
    };

    let total = all_items.len();
    let page: Vec<JsonValue> = all_items
        .into_iter()
        .skip(req.offset)
        .take(req.limit)
        .collect();
    let returned = page.len();

    JsonValue::obj(vec![
        ("kind", JsonValue::str_val(kind.as_str())),
        ("total", JsonValue::Uint(total as u64)),
        ("offset", JsonValue::Uint(req.offset as u64)),
        ("limit", JsonValue::Uint(req.limit as u64)),
        ("returned", JsonValue::Uint(returned as u64)),
        ("items", JsonValue::Array(page)),
    ])
}

fn encode_base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn encode_hex(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 0xf) as usize] as char);
    }
    out
}

fn format_slice(data: &[u8], view: StreamView) -> String {
    match view {
        StreamView::Utf8 | StreamView::Http => {
            let mut s = String::with_capacity(data.len());
            for &b in data {
                if b == b'\r' || b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b) {
                    s.push(b as char);
                } else {
                    s.push('.');
                }
            }
            s
        }
        StreamView::Hex => encode_hex(data),
        StreamView::RawB64 => encode_base64(data),
    }
}

fn build_stream(
    req: &ActionRequest,
    net: &NetworkAnalysis,
    proto: &ProtocolReport,
) -> Result<JsonValue, String> {
    let target_id = req
        .stream_id
        .as_deref()
        .or_else(|| net.streams.first().map(|s| s.id.as_str()))
        .ok_or_else(|| "no streams available in capture".to_string())?;
    let st = net
        .streams
        .iter()
        .find(|s| s.id == target_id)
        .ok_or_else(|| format!("stream '{}' not found", target_id))?;

    if req.view == StreamView::Http {
        let txns: Vec<JsonValue> = proto
            .http_txns
            .iter()
            .filter(|t| t.stream_id == st.id)
            .filter(|t| req.txn_id.as_deref().is_none_or(|id| id == t.txn_id))
            .take(10)
            .map(|t| {
                let req_body = &t.req_body[..t.req_body.len().min(req.length)];
                let res_body = &t.res_body[..t.res_body.len().min(req.length)];
                JsonValue::obj(vec![
                    ("txnId", JsonValue::str_val(&t.txn_id)),
                    ("method", JsonValue::str_val(&t.method)),
                    ("host", JsonValue::str_val(&t.host)),
                    ("path", JsonValue::str_val(&t.path)),
                    ("status", JsonValue::Uint(t.status as u64)),
                    ("reqBody", JsonValue::str_val(format_slice(req_body, StreamView::Utf8))),
                    ("resBody", JsonValue::str_val(format_slice(res_body, StreamView::Utf8))),
                    ("resDecompressed", JsonValue::Bool(t.res_decompressed)),
                ])
            })
            .collect();
        return Ok(JsonValue::obj(vec![
            ("streamId", JsonValue::str_val(&st.id)),
            ("view", JsonValue::str_val("http")),
            ("transactions", JsonValue::Array(txns)),
        ]));
    }

    let slice_dir = |buf: &[u8]| {
        let start = req.offset.min(buf.len());
        let end = start.saturating_add(req.length).min(buf.len());
        (format_slice(&buf[start..end], req.view), buf.len(), end < buf.len())
    };

    let (c2s_val, c2s_total, c2s_trunc) = if matches!(req.direction, Direction::Both | Direction::C2s) {
        let (d, t, tr) = slice_dir(&st.c2s);
        (JsonValue::str_val(d), t, tr)
    } else {
        (JsonValue::Null, st.c2s.len(), false)
    };
    let (s2c_val, s2c_total, s2c_trunc) = if matches!(req.direction, Direction::Both | Direction::S2c) {
        let (d, t, tr) = slice_dir(&st.s2c);
        (JsonValue::str_val(d), t, tr)
    } else {
        (JsonValue::Null, st.s2c.len(), false)
    };

    let view_str = match req.view {
        StreamView::Utf8 => "utf8",
        StreamView::Http => "http",
        StreamView::Hex => "hex",
        StreamView::RawB64 => "raw_b64",
    };

    Ok(JsonValue::obj(vec![
        ("streamId", JsonValue::str_val(&st.id)),
        ("proto", JsonValue::str_val(st.proto.as_str())),
        ("client", JsonValue::str_val(format!("{}:{}", st.client_ip, st.client_port))),
        ("server", JsonValue::str_val(format!("{}:{}", st.server_ip, st.server_port))),
        ("view", JsonValue::str_val(view_str)),
        ("offset", JsonValue::Uint(req.offset as u64)),
        ("length", JsonValue::Uint(req.length as u64)),
        ("c2sTotalBytes", JsonValue::Uint(c2s_total as u64)),
        ("s2cTotalBytes", JsonValue::Uint(s2c_total as u64)),
        ("c2sTruncated", JsonValue::Bool(c2s_trunc)),
        ("s2cTruncated", JsonValue::Bool(s2c_trunc)),
        ("c2s", c2s_val),
        ("s2c", s2c_val),
    ]))
}

fn build_extract(
    req: &ActionRequest,
    proto: &ProtocolReport,
    out_dir: Option<&Path>,
) -> Result<(JsonValue, Vec<ArtifactInfo>), (&'static str, String)> {
    let source_filter = req.source.as_deref().unwrap_or("all");
    let matching: Vec<_> = proto
        .objects
        .iter()
        .filter(|o| source_filter == "all" || o.source == source_filter)
        .filter(|o| req.stream_id.as_deref().is_none_or(|sid| sid == o.stream_id))
        .collect();

    let mut artifacts = Vec::new();
    let should_write = req.export || !req.outputs.is_empty();
    if should_write {
        let dir = out_dir.ok_or((
            "OUTPUT_ERROR",
            "cannot export files: no writable output_dir or EDGETOOLS_OUTPUT_DIR available".to_string(),
        ))?;
        let count = if req.outputs.is_empty() {
            matching.len().min(MAX_OUTPUT_FILES)
        } else {
            req.outputs.len().min(matching.len()).min(MAX_OUTPUT_FILES)
        };
        for i in 0..count {
            let obj = matching[i];
            let fname = if i < req.outputs.len() {
                req.outputs[i].clone()
            } else {
                obj.suggested_name.clone()
            };
            let info = write_flat_artifact(dir, &fname, &obj.format, &obj.data, artifacts.len())
                .map_err(|e| (e.code, e.message))?;
            artifacts.push(info);
        }
    }

    let items: Vec<JsonValue> = matching
        .iter()
        .take(req.limit)
        .map(|o| {
            JsonValue::obj(vec![
                ("id", JsonValue::str_val(&o.id)),
                ("source", JsonValue::str_val(&o.source)),
                ("streamId", JsonValue::str_val(&o.stream_id)),
                ("suggestedName", JsonValue::str_val(&o.suggested_name)),
                ("format", JsonValue::str_val(&o.format)),
                ("contentType", JsonValue::str_val(&o.content_type)),
                ("sizeBytes", JsonValue::Uint(o.data.len() as u64)),
                ("sha256", JsonValue::str_val(format!("sha256:{}", o.sha256))),
            ])
        })
        .collect();

    Ok((
        JsonValue::obj(vec![
            ("source", JsonValue::str_val(source_filter)),
            ("objectCount", JsonValue::Uint(matching.len() as u64)),
            ("exportedCount", JsonValue::Uint(artifacts.len() as u64)),
            ("objects", JsonValue::Array(items)),
        ]),
        artifacts,
    ))
}
