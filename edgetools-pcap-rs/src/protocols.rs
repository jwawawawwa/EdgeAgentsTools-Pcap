//! Protocol analyzers: HTTP/1.x, DNS, TLS ClientHello (SNI/ALPN/JA3), cleartext creds, file carving, anomalies.

use std::collections::{BTreeMap, BTreeSet};

use crate::deflate::{inflate_gzip, inflate_raw, inflate_zlib};
use crate::md5::md5_hex;
use crate::net::{DecodedPacket, L4Info, NetworkAnalysis, StreamData, TransportProto};
use crate::sha256::sha256_hex;
use crate::MAX_DECOMPRESSED_BYTES;

#[derive(Debug, Clone)]
pub struct HttpTxn {
    pub txn_id: String,
    pub stream_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub req_content_type: String,
    pub res_content_type: String,
    pub req_headers: BTreeMap<String, String>,
    pub res_headers: BTreeMap<String, String>,
    pub req_body: Vec<u8>,
    pub res_body: Vec<u8>,
    pub res_decompressed: bool,
    pub uploads: Vec<ExtractedObject>,
}

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub packet_index: usize,
    pub stream_id: Option<String>,
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub qname: String,
    pub qtype: String,
    pub answers: Vec<String>,
    pub max_label_len: usize,
    pub subdomain_entropy: f64,
}

#[derive(Debug, Clone)]
pub struct TlsClientHello {
    pub packet_index: usize,
    pub stream_id: Option<String>,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub record_version: u16,
    pub client_version: u16,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub ja3_string: String,
    pub ja3_md5: String,
}

#[derive(Debug, Clone)]
pub struct CredentialHit {
    pub protocol: String,
    pub stream_id: String,
    pub kind: String,
    pub username: String,
    pub secret: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedObject {
    pub id: String,
    pub source: String, // "http" | "stream" | "carve"
    pub stream_id: String,
    pub suggested_name: String,
    pub format: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct AnomalyFact {
    pub kind: String,
    pub severity: &'static str,
    pub anchor: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct StringFact {
    pub stream_id: String,
    pub direction: &'static str,
    pub offset: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct ProtocolReport {
    pub http_txns: Vec<HttpTxn>,
    pub dns_records: Vec<DnsRecord>,
    pub tls_hellos: Vec<TlsClientHello>,
    pub credentials: Vec<CredentialHit>,
    pub objects: Vec<ExtractedObject>,
    pub anomalies: Vec<AnomalyFact>,
    pub strings: Vec<StringFact>,
}

pub fn analyze_protocols(
    net: &NetworkAnalysis,
    malformed_packets: usize,
    truncated_at_byte: Option<u64>,
) -> ProtocolReport {
    let mut http_txns = Vec::new();
    let mut dns_records = Vec::new();
    let mut tls_hellos = Vec::new();
    let mut credentials = Vec::new();
    let mut objects = Vec::new();
    let mut anomalies = Vec::new();
    let mut strings = Vec::new();

    let mut obj_counter = 0usize;
    let mut seen_sha: BTreeSet<String> = BTreeSet::new();

    // 1. Stream-level protocol parsing (HTTP, FTP, SMTP, POP3, strings, carving)
    for st in &net.streams {
        if st.proto == TransportProto::Tcp {
            if st.retransmissions >= 3 {
                anomalies.push(AnomalyFact {
                    kind: "tcp_retransmissions".to_string(),
                    severity: "low",
                    anchor: st.id.clone(),
                    value: format!("{} retransmissions", st.retransmissions),
                });
            }
            if st.rst_count >= 2 {
                anomalies.push(AnomalyFact {
                    kind: "tcp_rst_burst".to_string(),
                    severity: "low",
                    anchor: st.id.clone(),
                    value: format!("{} RST packets", st.rst_count),
                });
            }

            // HTTP/1.x
            if starts_with_http_method(&st.c2s) {
                let txns = parse_http_stream(st, &mut obj_counter);
                for txn in txns {
                    extract_http_creds(&txn, &mut credentials);
                    if txn.status >= 400 {
                        anomalies.push(AnomalyFact {
                            kind: "http_error_status".to_string(),
                            severity: if txn.status >= 500 { "medium" } else { "low" },
                            anchor: format!("{}#{}", txn.stream_id, txn.txn_id),
                            value: format!("{} {} -> {}", txn.method, txn.path, txn.status),
                        });
                    }
                    for up in &txn.uploads {
                        if seen_sha.insert(up.sha256.clone()) {
                            objects.push(up.clone());
                        }
                    }
                    if !txn.res_body.is_empty() {
                        if let Some((ext, fmt)) = detect_magic(&txn.res_body) {
                            let h = sha256_hex(&txn.res_body);
                            if seen_sha.insert(h.clone()) {
                                obj_counter += 1;
                                objects.push(ExtractedObject {
                                    id: format!("obj:{}", obj_counter),
                                    source: "http".to_string(),
                                    stream_id: st.id.clone(),
                                    suggested_name: format!("http_{:02}.{}", obj_counter, ext),
                                    format: fmt.to_string(),
                                    content_type: txn.res_content_type.clone(),
                                    data: txn.res_body.clone(),
                                    sha256: h,
                                });
                            }
                        } else {
                            carve_embedded(&txn.res_body, &st.id, &mut obj_counter, &mut seen_sha, &mut objects);
                        }
                    }
                    http_txns.push(txn);
                }
            } else {
                // FTP / SMTP / POP3 cleartext credentials
                extract_cleartext_proto_creds(st, &mut credentials);
                carve_embedded(&st.c2s, &st.id, &mut obj_counter, &mut seen_sha, &mut objects);
                carve_embedded(&st.s2c, &st.id, &mut obj_counter, &mut seen_sha, &mut objects);
            }
        }

        // Extract printable ASCII strings (bounded per stream).
        if strings.len() < 1200 {
            extract_strings(&st.c2s, &st.id, "c2s", &mut strings, 1200);
            extract_strings(&st.s2c, &st.id, "s2c", &mut strings, 1200);
        }
    }

    // 2. Packet-level DNS, TLS ClientHello, ICMP anomalies
    for pkt in &net.packets {
        match &pkt.l4 {
            L4Info::Udp { src_port, dst_port, .. } => {
                if *src_port == 53 || *dst_port == 53 {
                    if let Some(rec) = parse_dns(&pkt.payload, pkt.index, pkt.stream_id.clone()) {
                        if rec.max_label_len >= 32 || rec.subdomain_entropy >= 3.8 {
                            anomalies.push(AnomalyFact {
                                kind: "dns_high_entropy_label".to_string(),
                                severity: "medium",
                                anchor: format!("pkt:{}", pkt.index),
                                value: format!(
                                    "{} (maxLabel={}, H={:.2})",
                                    rec.qname, rec.max_label_len, rec.subdomain_entropy
                                ),
                            });
                        }
                        dns_records.push(rec);
                    }
                }
            }
            L4Info::Tcp { src_port, dst_port, .. } => {
                if (*src_port == 53 || *dst_port == 53) && pkt.payload.len() > 2 {
                    let msg_len = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]) as usize;
                    if msg_len + 2 <= pkt.payload.len() {
                        if let Some(rec) = parse_dns(&pkt.payload[2..2 + msg_len], pkt.index, pkt.stream_id.clone()) {
                            dns_records.push(rec);
                        }
                    }
                }
                if let Some(ch) = parse_tls_client_hello(pkt, *dst_port) {
                    tls_hellos.push(ch);
                }
            }
            L4Info::Icmp { icmp_type, .. } => {
                if (*icmp_type == 8 || *icmp_type == 0) && !pkt.payload.is_empty() && !is_standard_icmp_payload(&pkt.payload) {
                    anomalies.push(AnomalyFact {
                        kind: "icmp_nonstandard_payload".to_string(),
                        severity: "medium",
                        anchor: format!("pkt:{}", pkt.index),
                        value: format!("type={} len={} preview={}", icmp_type, pkt.payload.len(), ascii_preview(&pkt.payload, 40)),
                    });
                }
            }
            _ => {}
        }
    }

    if !credentials.is_empty() {
        anomalies.push(AnomalyFact {
            kind: "cleartext_credentials".to_string(),
            severity: "high",
            anchor: credentials[0].stream_id.clone(),
            value: format!("{} credential hit(s) detected", credentials.len()),
        });
    }
    if malformed_packets > 0 || truncated_at_byte.is_some() {
        anomalies.push(AnomalyFact {
            kind: "capture_integrity_warning".to_string(),
            severity: "low",
            anchor: "file".to_string(),
            value: format!(
                "malformed={} truncatedAt={}",
                malformed_packets,
                truncated_at_byte.map(|v| v.to_string()).unwrap_or_else(|| "none".to_string())
            ),
        });
    }

    ProtocolReport {
        http_txns,
        dns_records,
        tls_hellos,
        credentials,
        objects,
        anomalies,
        strings,
    }
}

fn starts_with_http_method(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_headers(raw: &[u8]) -> (String, BTreeMap<String, String>) {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let start_line = lines.next().unwrap_or("").to_string();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (start_line, headers)
}

fn decode_chunked(data: &[u8], max_bytes: usize) -> Option<(Vec<u8>, usize)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let crlf = find_subslice(&data[pos..], b"\r\n")?;
        let line = std::str::from_utf8(&data[pos..pos + crlf]).ok()?;
        let hex = line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex, 16).ok()?;
        pos += crlf + 2;
        if chunk_len == 0 {
            if data[pos..].starts_with(b"\r\n") {
                pos += 2;
            }
            return Some((out, pos));
        }
        if pos + chunk_len > data.len() {
            return None;
        }
        let take = chunk_len.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&data[pos..pos + take]);
        pos += chunk_len;
        if data[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
}

fn read_http_message(buf: &[u8], start: usize) -> Option<(String, BTreeMap<String, String>, Vec<u8>, usize)> {
    if start >= buf.len() {
        return None;
    }
    let rel_end = find_subslice(&buf[start..], b"\r\n\r\n")?;
    let hdr_bytes = &buf[start..start + rel_end];
    let (start_line, headers) = parse_headers(hdr_bytes);
    let body_start = start + rel_end + 4;

    if let Some(te) = headers.get("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            if let Some((body, consumed)) = decode_chunked(&buf[body_start..], MAX_DECOMPRESSED_BYTES) {
                return Some((start_line, headers, body, body_start + consumed));
            }
            return Some((start_line, headers, buf[body_start..].to_vec(), buf.len()));
        }
    }
    if let Some(cl_str) = headers.get("content-length") {
        if let Ok(cl) = cl_str.trim().parse::<usize>() {
            let end = body_start.saturating_add(cl).min(buf.len());
            return Some((start_line, headers, buf[body_start..end].to_vec(), end));
        }
    }
    // Requests without Content-Length have empty body; responses consume remaining bytes.
    if start_line.starts_with("HTTP/") {
        Some((start_line, headers, buf[body_start..].to_vec(), buf.len()))
    } else {
        Some((start_line, headers, Vec::new(), body_start))
    }
}

fn maybe_decompress(headers: &BTreeMap<String, String>, body: Vec<u8>) -> (Vec<u8>, bool) {
    let enc = headers
        .get("content-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if enc.contains("gzip") || (body.len() >= 2 && body[0] == 0x1f && body[1] == 0x8b) {
        if let Ok(d) = inflate_gzip(&body, MAX_DECOMPRESSED_BYTES) {
            return (d, true);
        }
    } else if enc.contains("deflate") {
        if let Ok(d) = inflate_zlib(&body, MAX_DECOMPRESSED_BYTES) {
            return (d, true);
        }
        if let Ok(d) = inflate_raw(&body, MAX_DECOMPRESSED_BYTES) {
            return (d, true);
        }
    }
    (body, false)
}

fn parse_multipart_uploads(
    content_type: &str,
    body: &[u8],
    stream_id: &str,
    obj_counter: &mut usize,
) -> Vec<ExtractedObject> {
    let lower = content_type.to_ascii_lowercase();
    let Some(pos) = lower.find("boundary=") else {
        return Vec::new();
    };
    let mut boundary = content_type[pos + 9..].trim();
    if let Some(semi) = boundary.find(';') {
        boundary = &boundary[..semi];
    }
    boundary = boundary.trim_matches('"').trim();
    if boundary.is_empty() {
        return Vec::new();
    }
    let delim = format!("--{}", boundary);
    let delim_bytes = delim.as_bytes();
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = find_subslice(&body[cursor..], delim_bytes) {
        let part_start = cursor + rel + delim_bytes.len();
        if body[part_start..].starts_with(b"--") {
            break;
        }
        let after_nl = if body[part_start..].starts_with(b"\r\n") {
            part_start + 2
        } else {
            part_start
        };
        let Some(next_rel) = find_subslice(&body[after_nl..], delim_bytes) else {
            break;
        };
        let part = &body[after_nl..after_nl + next_rel];
        cursor = after_nl + next_rel;

        let Some(hdr_end) = find_subslice(part, b"\r\n\r\n") else {
            continue;
        };
        let hdr_text = String::from_utf8_lossy(&part[..hdr_end]);
        let mut content_bytes = &part[hdr_end + 4..];
        if content_bytes.ends_with(b"\r\n") {
            content_bytes = &content_bytes[..content_bytes.len() - 2];
        }
        let mut filename: Option<String> = None;
        let mut part_ct = "application/octet-stream".to_string();
        for line in hdr_text.split("\r\n") {
            let l = line.to_ascii_lowercase();
            if l.starts_with("content-disposition:") {
                if let Some(fn_pos) = l.find("filename=") {
                    let mut val = line[fn_pos + 9..].trim();
                    if let Some(semi) = val.find(';') {
                        val = &val[..semi];
                    }
                    let clean = val.trim_matches('"').trim();
                    if !clean.is_empty() {
                        filename = Some(clean.to_string());
                    }
                }
            } else if l.starts_with("content-type:") {
                if let Some((_, v)) = line.split_once(':') {
                    part_ct = v.trim().to_string();
                }
            }
        }
        if let Some(fname) = filename {
            if !content_bytes.is_empty() {
                *obj_counter += 1;
                let safe_name = sanitize_name(&fname, *obj_counter);
                let fmt = detect_magic(content_bytes)
                    .map(|(_, f)| f.to_string())
                    .unwrap_or_else(|| "bin".to_string());
                out.push(ExtractedObject {
                    id: format!("obj:{}", *obj_counter),
                    source: "http".to_string(),
                    stream_id: stream_id.to_string(),
                    suggested_name: safe_name,
                    format: fmt,
                    content_type: part_ct,
                    data: content_bytes.to_vec(),
                    sha256: sha256_hex(content_bytes),
                });
            }
        }
    }
    out
}

fn sanitize_name(raw: &str, idx: usize) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut cleaned = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    cleaned = cleaned.replace("..", "_");
    while cleaned.starts_with('.') || cleaned.starts_with('-') || cleaned.starts_with('_') {
        cleaned.remove(0);
    }
    if cleaned.is_empty() {
        format!("upload_{:02}.bin", idx)
    } else if cleaned.len() > 100 {
        cleaned.chars().take(100).collect()
    } else {
        cleaned
    }
}

fn parse_http_stream(st: &StreamData, obj_counter: &mut usize) -> Vec<HttpTxn> {
    let mut reqs = Vec::new();
    let mut cpos = 0usize;
    while reqs.len() < 64 {
        if cpos >= st.c2s.len() || !starts_with_http_method(&st.c2s[cpos..]) {
            break;
        }
        let Some((line, hdrs, body, next)) = read_http_message(&st.c2s, cpos) else {
            break;
        };
        if next <= cpos {
            break;
        }
        reqs.push((line, hdrs, body));
        cpos = next;
    }

    let mut ress = Vec::new();
    let mut spos = 0usize;
    while ress.len() < 64 {
        if spos >= st.s2c.len() || !st.s2c[spos..].starts_with(b"HTTP/") {
            break;
        }
        let Some((line, hdrs, body, next)) = read_http_message(&st.s2c, spos) else {
            break;
        };
        if next <= spos {
            break;
        }
        ress.push((line, hdrs, body));
        spos = next;
    }

    let mut txns = Vec::new();
    for (i, (req_line, req_hdrs, req_raw_body)) in reqs.into_iter().enumerate() {
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let host = req_hdrs.get("host").cloned().unwrap_or_else(|| st.server_ip.clone());
        let req_ct = req_hdrs.get("content-type").cloned().unwrap_or_default();
        let (req_body, _) = maybe_decompress(&req_hdrs, req_raw_body);
        let uploads = if req_ct.to_ascii_lowercase().contains("multipart/form-data") {
            parse_multipart_uploads(&req_ct, &req_body, &st.id, obj_counter)
        } else {
            Vec::new()
        };

        let (status, res_hdrs, res_ct, res_body, res_decompressed) = if let Some((rline, rhdrs, rbody)) = ress.get(i) {
            let st_code = rline
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let rct = rhdrs.get("content-type").cloned().unwrap_or_default();
            let (dec, flag) = maybe_decompress(rhdrs, rbody.clone());
            (st_code, rhdrs.clone(), rct, dec, flag)
        } else {
            (0, BTreeMap::new(), String::new(), Vec::new(), false)
        };

        txns.push(HttpTxn {
            txn_id: format!("txn:{}", i),
            stream_id: st.id.clone(),
            method,
            host,
            path,
            status,
            req_content_type: req_ct,
            res_content_type: res_ct,
            req_headers: req_hdrs,
            res_headers: res_hdrs,
            req_body,
            res_body,
            res_decompressed,
            uploads,
        });
    }
    txns
}

pub fn decode_base64_lenient(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if chunk.len() >= 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() >= 4 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    Some(out)
}

fn extract_http_creds(txn: &HttpTxn, out: &mut Vec<CredentialHit>) {
    if let Some(auth) = txn.req_headers.get("authorization") {
        let lower = auth.to_ascii_lowercase();
        if lower.starts_with("basic ") {
            let b64 = auth[6..].trim();
            if let Some(dec) = decode_base64_lenient(b64) {
                let s = String::from_utf8_lossy(&dec).to_string();
                let (u, p) = s.split_once(':').unwrap_or((&s, ""));
                out.push(CredentialHit {
                    protocol: "HTTP".to_string(),
                    stream_id: txn.stream_id.clone(),
                    kind: "basic_auth".to_string(),
                    username: u.to_string(),
                    secret: p.to_string(),
                    detail: format!("{} {}", txn.method, txn.path),
                });
            }
        } else if lower.starts_with("bearer ") {
            out.push(CredentialHit {
                protocol: "HTTP".to_string(),
                stream_id: txn.stream_id.clone(),
                kind: "bearer_token".to_string(),
                username: String::new(),
                secret: auth[7..].trim().to_string(),
                detail: format!("{} {}", txn.method, txn.path),
            });
        }
    }
    if !txn.req_body.is_empty() && txn.req_content_type.to_ascii_lowercase().contains("x-www-form-urlencoded") {
        let body = String::from_utf8_lossy(&txn.req_body);
        let mut user = String::new();
        let mut pass = String::new();
        for pair in body.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if matches!(kl.as_str(), "user" | "username" | "email" | "login" | "account") {
                    user = v.to_string();
                } else if matches!(kl.as_str(), "pass" | "password" | "pwd" | "passwd") {
                    pass = v.to_string();
                }
            }
        }
        if !user.is_empty() || !pass.is_empty() {
            out.push(CredentialHit {
                protocol: "HTTP".to_string(),
                stream_id: txn.stream_id.clone(),
                kind: "form_login".to_string(),
                username: user,
                secret: pass,
                detail: format!("{} {}", txn.method, txn.path),
            });
        }
    }
}

fn extract_cleartext_proto_creds(st: &StreamData, out: &mut Vec<CredentialHit>) {
    let text = String::from_utf8_lossy(&st.c2s);
    if st.server_port == 21 || text.contains("USER ") && text.contains("PASS ") {
        let mut last_user = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(u) = trimmed.strip_prefix("USER ").or_else(|| trimmed.strip_prefix("user ")) {
                last_user = u.trim().to_string();
            } else if let Some(p) = trimmed.strip_prefix("PASS ").or_else(|| trimmed.strip_prefix("pass ")) {
                out.push(CredentialHit {
                    protocol: if st.server_port == 110 { "POP3" } else { "FTP" }.to_string(),
                    stream_id: st.id.clone(),
                    kind: "user_pass".to_string(),
                    username: last_user.clone(),
                    secret: p.trim().to_string(),
                    detail: format!("{}:{}", st.server_ip, st.server_port),
                });
            }
        }
    } else if st.server_port == 25 || st.server_port == 587 || text.contains("AUTH PLAIN") {
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("AUTH PLAIN ") {
                if let Some(dec) = decode_base64_lenient(rest.trim()) {
                    let parts: Vec<&[u8]> = dec.split(|&b| b == 0).collect();
                    if parts.len() >= 3 {
                        out.push(CredentialHit {
                            protocol: "SMTP".to_string(),
                            stream_id: st.id.clone(),
                            kind: "auth_plain".to_string(),
                            username: String::from_utf8_lossy(parts[1]).to_string(),
                            secret: String::from_utf8_lossy(parts[2]).to_string(),
                            detail: format!("{}:{}", st.server_ip, st.server_port),
                        });
                    }
                }
            }
        }
    }
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_pos = None;
    let mut jumps = 0usize;
    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            if next_pos.is_none() {
                next_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if next_pos.is_none() {
                next_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            pos = ptr;
        } else {
            let l = len as usize;
            pos += 1;
            if pos + l > msg.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&msg[pos..pos + l]).to_string());
            pos += l;
        }
    }
    Some((labels.join("."), next_pos.unwrap_or(pos)))
}

fn qtype_name(qt: u16) -> String {
    match qt {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        255 => "ANY",
        _ => return format!("TYPE{}", qt),
    }
    .to_string()
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut h = 0.0;
    for c in counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn parse_dns(msg: &[u8], pkt_index: usize, stream_id: Option<String>) -> Option<DnsRecord> {
    if msg.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qdcount == 0 || qdcount > 64 {
        return None;
    }
    let mut pos = 12usize;
    let (qname, after_qname) = read_dns_name(msg, pos)?;
    if after_qname + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[after_qname], msg[after_qname + 1]]);
    pos = after_qname + 4;
    for _ in 1..qdcount {
        let (_, np) = read_dns_name(msg, pos)?;
        if np + 4 > msg.len() {
            break;
        }
        pos = np + 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount.min(16) {
        let Some((_, np)) = read_dns_name(msg, pos) else {
            break;
        };
        if np + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[np], msg[np + 1]]);
        let rdlen = u16::from_be_bytes([msg[np + 8], msg[np + 9]]) as usize;
        let rdata_start = np + 10;
        if rdata_start + rdlen > msg.len() {
            break;
        }
        let rdata = &msg[rdata_start..rdata_start + rdlen];
        match rtype {
            1 if rdlen == 4 => answers.push(format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3])),
            28 if rdlen == 16 => {
                let mut parts = [0u16; 8];
                for i in 0..8 {
                    parts[i] = u16::from_be_bytes([rdata[i * 2], rdata[i * 2 + 1]]);
                }
                answers.push(format!(
                    "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                    parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]
                ));
            }
            5 | 2 | 12 => {
                if let Some((n, _)) = read_dns_name(msg, rdata_start) {
                    answers.push(n);
                }
            }
            16 => {
                if !rdata.is_empty() {
                    let tlen = (rdata[0] as usize).min(rdata.len() - 1);
                    answers.push(String::from_utf8_lossy(&rdata[1..1 + tlen]).to_string());
                }
            }
            _ => {}
        }
        pos = rdata_start + rdlen;
    }

    let labels: Vec<&str> = qname.split('.').filter(|s| !s.is_empty()).collect();
    let sub_labels = if labels.len() > 2 {
        &labels[..labels.len() - 2]
    } else {
        &labels[..]
    };
    let max_label_len = sub_labels.iter().map(|s| s.len()).max().unwrap_or(0);
    let sub_joined = sub_labels.join("");
    let subdomain_entropy = shannon_entropy(&sub_joined);

    Some(DnsRecord {
        packet_index: pkt_index,
        stream_id,
        tx_id,
        is_response,
        rcode,
        qname,
        qtype: qtype_name(qtype),
        answers,
        max_label_len,
        subdomain_entropy,
    })
}

fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

fn parse_tls_client_hello(pkt: &DecodedPacket, dst_port: u16) -> Option<TlsClientHello> {
    let d = &pkt.payload;
    if d.len() < 43 || d[0] != 0x16 || d[1] != 0x03 || d[5] != 0x01 {
        return None;
    }
    let record_version = u16::from_be_bytes([d[1], d[2]]);
    let client_version = u16::from_be_bytes([d[9], d[10]]);
    let mut pos = 43usize;
    if pos >= d.len() {
        return None;
    }
    let sid_len = d[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > d.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > d.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    for pair in d[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([pair[0], pair[1]]);
        if !is_grease(cs) {
            ciphers.push(cs.to_string());
        }
    }
    pos += cs_len;
    if pos >= d.len() {
        return None;
    }
    let comp_len = d[pos] as usize;
    pos += 1 + comp_len;

    let mut exts = Vec::new();
    let mut curves = Vec::new();
    let mut ec_fmts = Vec::new();
    let mut sni = None;
    let mut alpn = Vec::new();

    if pos + 2 <= d.len() {
        let ext_total = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(d.len());
        while pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([d[pos], d[pos + 1]]);
            let elen = u16::from_be_bytes([d[pos + 2], d[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > ext_end {
                break;
            }
            let edata = &d[pos..pos + elen];
            if !is_grease(etype) {
                exts.push(etype.to_string());
            }
            match etype {
                0x0000 if edata.len() >= 5 => {
                    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    if 2 + list_len <= edata.len() && edata[2] == 0 {
                        let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + nlen <= edata.len() {
                            sni = Some(String::from_utf8_lossy(&edata[5..5 + nlen]).to_string());
                        }
                    }
                }
                0x000a if edata.len() >= 2 => {
                    let clen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let end = (2 + clen).min(edata.len());
                    for pair in edata[2..end].chunks_exact(2) {
                        let c = u16::from_be_bytes([pair[0], pair[1]]);
                        if !is_grease(c) {
                            curves.push(c.to_string());
                        }
                    }
                }
                0x000b if !edata.is_empty() => {
                    let flen = edata[0] as usize;
                    let end = (1 + flen).min(edata.len());
                    for &f in &edata[1..end] {
                        ec_fmts.push(f.to_string());
                    }
                }
                0x0010 if edata.len() >= 2 => {
                    let llen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let mut ap = 2usize;
                    let end = (2 + llen).min(edata.len());
                    while ap < end {
                        let plen = edata[ap] as usize;
                        ap += 1;
                        if ap + plen > end {
                            break;
                        }
                        alpn.push(String::from_utf8_lossy(&edata[ap..ap + plen]).to_string());
                        ap += plen;
                    }
                }
                _ => {}
            }
            pos += elen;
        }
    }

    let ja3_string = format!(
        "{},{},{},{},{}",
        client_version,
        ciphers.join("-"),
        exts.join("-"),
        curves.join("-"),
        ec_fmts.join("-")
    );
    let ja3_md5 = md5_hex(ja3_string.as_bytes());

    Some(TlsClientHello {
        packet_index: pkt.index,
        stream_id: pkt.stream_id.clone(),
        src_ip: pkt.src_ip.clone(),
        dst_ip: pkt.dst_ip.clone(),
        dst_port,
        record_version,
        client_version,
        sni,
        alpn,
        ja3_string,
        ja3_md5,
    })
}

fn is_standard_icmp_payload(p: &[u8]) -> bool {
    if p.starts_with(b"abcdefghijklmnopqrstuvw") {
        return true;
    }
    if p.len() >= 16 && p[0] == 0x10 && p[1] == 0x11 && p[2] == 0x12 && p[3] == 0x13 {
        return true;
    }
    false
}

pub fn ascii_preview(data: &[u8], max_chars: usize) -> String {
    let mut s = String::with_capacity(max_chars);
    for &b in data.iter().take(max_chars) {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        } else {
            s.push('.');
        }
    }
    s
}

pub fn detect_magic(data: &[u8]) -> Option<(&'static str, &'static str)> {
    if data.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) {
        Some(("png", "png"))
    } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
        Some(("jpg", "jpeg"))
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(("gif", "gif"))
    } else if data.starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
        Some(("zip", "zip"))
    } else if data.starts_with(b"%PDF-") {
        Some(("pdf", "pdf"))
    } else if data.starts_with(&[0x1f, 0x8b, 0x08]) {
        Some(("gz", "gzip"))
    } else if data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        Some(("7z", "7z"))
    } else if data.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]) {
        Some(("rar", "rar"))
    } else if data.starts_with(&[0x7f, 0x45, 0x4c, 0x46]) {
        Some(("elf", "elf"))
    } else if data.starts_with(b"SQLite format 3\0") {
        Some(("sqlite", "sqlite"))
    } else {
        None
    }
}

fn find_file_end(buf: &[u8], fmt: &str) -> usize {
    match fmt {
        "png" => {
            if let Some(p) = find_subslice(buf, b"IEND\xaeB`\x82") {
                return p + 8;
            }
            buf.len()
        }
        "jpeg" => {
            if let Some(p) = find_subslice(buf, &[0xff, 0xd9]) {
                return p + 2;
            }
            buf.len()
        }
        "zip" => {
            if let Some(p) = find_subslice(buf, &[0x50, 0x4b, 0x05, 0x06]) {
                if p + 22 <= buf.len() {
                    let clen = u16::from_le_bytes([buf[p + 20], buf[p + 21]]) as usize;
                    return (p + 22 + clen).min(buf.len());
                }
            }
            buf.len()
        }
        "pdf" => {
            if let Some(p) = find_subslice(buf, b"%%EOF") {
                return (p + 5).min(buf.len());
            }
            buf.len()
        }
        _ => buf.len(),
    }
}

fn carve_embedded(
    buf: &[u8],
    stream_id: &str,
    obj_counter: &mut usize,
    seen_sha: &mut BTreeSet<String>,
    objects: &mut Vec<ExtractedObject>,
) {
    if buf.len() < 16 || objects.len() >= 32 {
        return;
    }
    const MAGICS: &[(&[u8], &str, &str)] = &[
        (&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "png", "png"),
        (&[0x50, 0x4b, 0x03, 0x04], "zip", "zip"),
        (b"%PDF-", "pdf", "pdf"),
        (&[0x7f, 0x45, 0x4c, 0x46], "elf", "elf"),
        (&[0xff, 0xd8, 0xff], "jpg", "jpeg"),
        (b"GIF89a", "gif", "gif"),
    ];
    for &(magic, ext, fmt) in MAGICS {
        if let Some(pos) = find_subslice(buf, magic) {
            let slice = &buf[pos..];
            let end = find_file_end(slice, fmt);
            if end < magic.len() + 4 {
                continue;
            }
            let data = &slice[..end];
            let h = sha256_hex(data);
            if seen_sha.insert(h.clone()) {
                *obj_counter += 1;
                objects.push(ExtractedObject {
                    id: format!("obj:{}", *obj_counter),
                    source: "carve".to_string(),
                    stream_id: stream_id.to_string(),
                    suggested_name: format!("carved_{:02}.{}", *obj_counter, ext),
                    format: fmt.to_string(),
                    content_type: format!("application/{}", fmt),
                    data: data.to_vec(),
                    sha256: h,
                });
            }
        }
    }
}

fn extract_strings(
    buf: &[u8],
    stream_id: &str,
    direction: &'static str,
    out: &mut Vec<StringFact>,
    cap: usize,
) {
    let mut start = None;
    for (i, &b) in buf.iter().enumerate() {
        let is_print = (0x20..=0x7e).contains(&b);
        if is_print {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= 6 {
                let text = String::from_utf8_lossy(&buf[s..i]);
                let clipped = if text.len() > 160 {
                    format!("{}...", &text[..157])
                } else {
                    text.to_string()
                };
                out.push(StringFact {
                    stream_id: stream_id.to_string(),
                    direction,
                    offset: s,
                    text: clipped,
                });
                if out.len() >= cap {
                    return;
                }
            }
        }
    }
    if let Some(s) = start {
        if buf.len() - s >= 6 && out.len() < cap {
            let text = String::from_utf8_lossy(&buf[s..]);
            let clipped = if text.len() > 160 {
                format!("{}...", &text[..157])
            } else {
                text.to_string()
            };
            out.push(StringFact {
                stream_id: stream_id.to_string(),
                direction,
                offset: s,
                text: clipped,
            });
        }
    }
}
