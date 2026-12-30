//! HTTP/1.x parser with chunked decoding, gzip/deflate decompression, multipart uploads,
//! latency tracking (for time-based blind SQLi), and HTTP 206 Content-Range reassembly.

use std::collections::BTreeMap;

use crate::crypto::sha256_hex;
use crate::deflate::{inflate_gzip, inflate_raw, inflate_zlib};
use crate::net::{NetworkAnalysis, StreamData, TransportProto};
use crate::MAX_DECOMPRESSED_BYTES;

#[derive(Debug, Clone)]
pub struct HttpUpload {
    pub stream_id: String,
    pub txn_id: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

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
    pub req_ts_ns: u64,
    pub res_ts_ns: u64,
    pub latency_ms: u64,
    pub uploads: Vec<HttpUpload>,
}

#[derive(Debug, Clone)]
pub struct RangeReassembled {
    pub key: String,
    pub slice_count: usize,
    pub total_size: usize,
    pub covered_bytes: usize,
    pub coverage_pct: f64,
    pub data: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct HttpAnalysis {
    pub txns: Vec<HttpTxn>,
    pub uploads: Vec<HttpUpload>,
    pub range_files: Vec<RangeReassembled>,
}

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn starts_with_http_method(buf: &[u8]) -> bool {
    const M: &[&[u8]] = &[b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH "];
    M.iter().any(|m| buf.starts_with(m))
}

fn parse_headers(raw: &[u8]) -> (String, BTreeMap<String, String>) {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let start = lines.next().unwrap_or("").to_string();
    let mut hdrs = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    (start, hdrs)
}

fn decode_chunked(data: &[u8], max_bytes: usize) -> Option<(Vec<u8>, usize)> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let crlf = find_subslice(&data[pos..], b"\r\n")?;
        let line = std::str::from_utf8(&data[pos..pos + crlf]).ok()?;
        let hex = line.split(';').next()?.trim();
        let len = usize::from_str_radix(hex, 16).ok()?;
        pos += crlf + 2;
        if len == 0 {
            if data[pos..].starts_with(b"\r\n") { pos += 2; }
            return Some((out, pos));
        }
        if pos + len > data.len() { return None; }
        let take = len.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&data[pos..pos + take]);
        pos += len;
        if data[pos..].starts_with(b"\r\n") { pos += 2; }
    }
}

fn read_http_msg(buf: &[u8], start: usize, bodiless_req: bool) -> Option<(String, BTreeMap<String, String>, Vec<u8>, usize)> {
    if start >= buf.len() { return None; }
    let rel_end = find_subslice(&buf[start..], b"\r\n\r\n")?;
    let (line, hdrs) = parse_headers(&buf[start..start + rel_end]);
    let bstart = start + rel_end + 4;
    if line.starts_with("HTTP/") {
        if bodiless_req {
            return Some((line, hdrs, Vec::new(), bstart));
        }
        if let Some(code) = line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()) {
            if matches!(code, 100..=199 | 204 | 304) {
                return Some((line, hdrs, Vec::new(), bstart));
            }
        }
    }
    if let Some(te) = hdrs.get("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            if let Some((body, consumed)) = decode_chunked(&buf[bstart..], MAX_DECOMPRESSED_BYTES) {
                return Some((line, hdrs, body, bstart + consumed));
            }
            return Some((line, hdrs, buf[bstart..].to_vec(), buf.len()));
        }
    }
    if let Some(cl_s) = hdrs.get("content-length") {
        if let Ok(cl) = cl_s.trim().parse::<usize>() {
            let end = bstart.saturating_add(cl).min(buf.len());
            return Some((line, hdrs, buf[bstart..end].to_vec(), end));
        }
    }
    if line.starts_with("HTTP/") {
        Some((line, hdrs, buf[bstart..].to_vec(), buf.len()))
    } else {
        Some((line, hdrs, Vec::new(), bstart))
    }
}

fn maybe_decompress(hdrs: &BTreeMap<String, String>, body: Vec<u8>) -> (Vec<u8>, bool) {
    let enc = hdrs.get("content-encoding").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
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

fn sanitize_upload_name(raw: &str, idx: usize) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut s = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    s = s.replace("..", "_");
    while s.starts_with('.') || s.starts_with('-') || s.starts_with('_') {
        s.remove(0);
    }
    if s.is_empty() { format!("upload_{:02}.bin", idx) } else { s.chars().take(96).collect() }
}

fn parse_multipart(ct: &str, body: &[u8], stream_id: &str, txn_id: &str) -> Vec<HttpUpload> {
    let low = ct.to_ascii_lowercase();
    let Some(pos) = low.find("boundary=") else { return Vec::new(); };
    let mut boundary = ct[pos + 9..].trim();
    if let Some(semi) = boundary.find(';') { boundary = &boundary[..semi]; }
    boundary = boundary.trim_matches('"').trim();
    if boundary.is_empty() { return Vec::new(); }
    let delim = format!("--{}", boundary);
    let dbytes = delim.as_bytes();
    let mut out = Vec::new();
    let mut cur = 0usize;
    let mut idx = 0usize;
    while let Some(rel) = find_subslice(&body[cur..], dbytes) {
        let pstart = cur + rel + dbytes.len();
        if body[pstart..].starts_with(b"--") { break; }
        let after = if body[pstart..].starts_with(b"\r\n") { pstart + 2 } else { pstart };
        let Some(nrel) = find_subslice(&body[after..], dbytes) else { break; };
        let part = &body[after..after + nrel];
        cur = after + nrel;
        let Some(hend) = find_subslice(part, b"\r\n\r\n") else { continue; };
        let htxt = String::from_utf8_lossy(&part[..hend]);
        let mut data = &part[hend + 4..];
        if data.ends_with(b"\r\n") { data = &data[..data.len() - 2]; }
        let mut fname = None;
        let mut pct = "application/octet-stream".to_string();
        for line in htxt.split("\r\n") {
            let l = line.to_ascii_lowercase();
            if l.starts_with("content-disposition:") {
                if let Some(fp) = l.find("filename=") {
                    let mut v = line[fp + 9..].trim();
                    if let Some(semi) = v.find(';') { v = &v[..semi]; }
                    let clean = v.trim_matches('"').trim();
                    if !clean.is_empty() { fname = Some(clean.to_string()); }
                }
            } else if l.starts_with("content-type:") {
                if let Some((_, v)) = line.split_once(':') { pct = v.trim().to_string(); }
            }
        }
        if let Some(f) = fname {
            if !data.is_empty() {
                idx += 1;
                out.push(HttpUpload {
                    stream_id: stream_id.to_string(),
                    txn_id: txn_id.to_string(),
                    filename: sanitize_upload_name(&f, idx),
                    content_type: pct,
                    data: data.to_vec(),
                    sha256: sha256_hex(data),
                });
            }
        }
    }
    out
}

fn find_ts_for_offset(st: &StreamData, from_client: bool, offset: usize) -> u64 {
    for &(ts, fc, off, len) in &st.events {
        if fc == from_client && offset >= off && offset < off + len.max(1) {
            return ts;
        }
    }
    for &(ts, fc, off, _) in &st.events {
        if fc == from_client && off >= offset {
            return ts;
        }
    }
    st.first_ts_ns
}

/// Parses `Content-Range: bytes START-END/TOTAL` (returns `(start, end_inclusive, total)`).
fn parse_content_range(val: &str) -> Option<(usize, usize, Option<usize>)> {
    let low = val.trim().to_ascii_lowercase();
    let rest = low.strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (s_str, e_str) = range_part.split_once('-')?;
    let start = s_str.trim().parse::<usize>().ok()?;
    let end = e_str.trim().parse::<usize>().ok()?;
    if end < start { return None; }
    let total = if total_part.trim() == "*" {
        None
    } else {
        total_part.trim().parse::<usize>().ok()
    };
    Some((start, end, total))
}

pub fn analyze_http(net: &NetworkAnalysis) -> HttpAnalysis {
    let mut txns = Vec::new();
    let mut uploads = Vec::new();
    let mut ranges: BTreeMap<String, Vec<(usize, usize, Option<usize>, Vec<u8>)>> = BTreeMap::new();

    for st in &net.streams {
        if st.proto != TransportProto::Tcp || !starts_with_http_method(&st.c2s) {
            continue;
        }
        let mut reqs = Vec::new();
        let mut cpos = 0usize;
        while reqs.len() < 512 && cpos < st.c2s.len() && starts_with_http_method(&st.c2s[cpos..]) {
            let Some((line, hdrs, body, next)) = read_http_msg(&st.c2s, cpos, false) else { break; };
            if next <= cpos { break; }
            let ts = find_ts_for_offset(st, true, cpos);
            reqs.push((line, hdrs, body, ts));
            cpos = next;
        }
        let mut ress = Vec::new();
        let mut spos = 0usize;
        while ress.len() < 512 && spos < st.s2c.len() && st.s2c[spos..].starts_with(b"HTTP/") {
            let is_head = reqs.get(ress.len()).map(|r| r.0.starts_with("HEAD ")).unwrap_or(false);
            let Some((line, hdrs, body, next)) = read_http_msg(&st.s2c, spos, is_head) else { break; };
            if next <= spos { break; }
            let ts = find_ts_for_offset(st, false, spos);
            ress.push((line, hdrs, body, ts));
            spos = next;
        }

        for (i, (rline, rhdrs, rraw, req_ts)) in reqs.into_iter().enumerate() {
            let mut parts = rline.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let host = rhdrs.get("host").cloned().unwrap_or_else(|| st.server_ip.clone());
            let req_ct = rhdrs.get("content-type").cloned().unwrap_or_default();
            let (req_body, _) = maybe_decompress(&rhdrs, rraw);
            let txn_id = format!("txn:{}", i);
            let tx_uploads = if req_ct.to_ascii_lowercase().contains("multipart/form-data") {
                parse_multipart(&req_ct, &req_body, &st.id, &txn_id)
            } else {
                Vec::new()
            };
            uploads.extend(tx_uploads.clone());

            let (status, res_hdrs, res_ct, res_body, res_dec, res_ts) = if let Some((sl, sh, sb, ts)) = ress.get(i) {
                let code = sl.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
                let ct = sh.get("content-type").cloned().unwrap_or_default();
                let (dec, flag) = maybe_decompress(sh, sb.clone());
                (code, sh.clone(), ct, dec, flag, *ts)
            } else {
                (0, BTreeMap::new(), String::new(), Vec::new(), false, req_ts)
            };

            if status == 206 {
                if let Some(cr) = res_hdrs.get("content-range") {
                    if let Some((start, end, total)) = parse_content_range(cr) {
                        let key = if let Some(etag) = res_hdrs.get("etag") {
                            format!("{}{}#{}", host, path, etag)
                        } else {
                            format!("{}{}", host, path)
                        };
                        if end < 16 * 1024 * 1024 {
                            ranges.entry(key).or_default().push((start, end, total, res_body.clone()));
                        }
                    }
                }
            }

            let latency_ms = res_ts.saturating_sub(req_ts) / 1_000_000;
            txns.push(HttpTxn {
                txn_id,
                stream_id: st.id.clone(),
                method,
                host,
                path,
                status,
                req_content_type: req_ct,
                res_content_type: res_ct,
                req_headers: rhdrs,
                res_headers: res_hdrs,
                req_body,
                res_body,
                res_decompressed: res_dec,
                req_ts_ns: req_ts,
                res_ts_ns: res_ts,
                latency_ms,
                uploads: tx_uploads,
            });
        }
    }

    let mut range_files = Vec::new();
    for (key, mut slices) in ranges {
        if slices.len() < 2 {
            continue;
        }
        slices.sort_by_key(|(s, _, _, _)| *s);
        let max_end = slices.iter().map(|(_, e, t, _)| t.unwrap_or(e + 1)).max().unwrap_or(0);
        if max_end == 0 || max_end > 16 * 1024 * 1024 {
            continue;
        }
        let mut buf = vec![0u8; max_end];
        let mut covered = vec![false; max_end];
        for (start, _end, _, data) in &slices {
            for (j, &b) in data.iter().enumerate() {
                let idx = start + j;
                if idx < buf.len() {
                    buf[idx] = b;
                    covered[idx] = true;
                }
            }
        }
        let covered_bytes = covered.iter().filter(|&&c| c).count();
        let coverage_pct = (covered_bytes as f64 * 100.0) / (max_end as f64);
        range_files.push(RangeReassembled {
            key,
            slice_count: slices.len(),
            total_size: max_end,
            covered_bytes,
            coverage_pct,
            sha256: sha256_hex(&buf),
            data: buf,
        });
    }

    HttpAnalysis {
        txns,
        uploads,
        range_files,
    }
}
