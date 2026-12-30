//! High-signal CTF hunters & protocol decryptors:
//! - Flag pattern hunter (12 built-in prefixes + custom pattern + 4-layer auto-decode)
//! - Boolean & Time-based Blind SQLi solver
//! - Webshell detector & decryptor (AntSword, Behinder AES-128, Godzilla AES/XOR+gzip, Generic)
//! - Cleartext credentials (HTTP Basic/Bearer/Form, FTP, SMTP, POP3, IRC)
//! - FTP PASV data-stream file extraction, SMTP MIME attachment extraction, Telnet/IRC transcripts.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{
    aes128_cbc_decrypt, aes128_ecb_decrypt, auto_decode_chain, base64_decode, md5_hex,
    printable_ratio, quoted_printable_decode, sha256_hex, url_decode,
};
use crate::deflate::inflate_gzip;
use crate::dns_icmp::CovertReport;
use crate::forensics::ForensicsReport;
use crate::http::{find_subslice, HttpAnalysis};
use crate::net::{NetworkAnalysis, TransportProto};
use crate::usb::UsbAnalysis;
use crate::MAX_DECOMPRESSED_BYTES;

pub const DEFAULT_FLAG_PREFIXES: &[&str] = &[
    "flag", "ctf", "dasctf", "nssctf", "iscc", "picoctf",
    "htb", "sctf", "qwb", "xctf", "hgame", "actf",
];

#[derive(Debug, Clone)]
pub struct FlagHit {
    pub value: String,
    pub source: String,
    pub anchor: String,
    pub decode_chain: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CredHit {
    pub protocol: String,
    pub stream_id: String,
    pub kind: String,
    pub username: String,
    pub secret: String,
}

#[derive(Debug, Clone)]
pub struct SqliFinding {
    pub mode: String, // "boolean" | "time"
    pub endpoint: String,
    pub sample_count: usize,
    pub reconstructed: String,
    pub positions_recovered: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct WebshellHit {
    pub family: String, // "antsword" | "behinder" | "godzilla" | "generic"
    pub stream_id: String,
    pub txn_id: String,
    pub path: String,
    pub key_used: Option<String>,
    pub req_decoded: String,
    pub res_decoded: String,
}

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub source: String, // "ftp" | "smtp"
    pub stream_id: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct PlaintextTranscript {
    pub protocol: String, // "ftp" | "smtp" | "telnet" | "irc"
    pub stream_id: String,
    pub summary: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct DecodeChainFinding {
    pub source: String,
    pub anchor: String,
    pub chain: Vec<String>,
    pub decoded: String,
    pub flag_hit: bool,
}

#[derive(Debug, Clone)]
pub struct CtfReport {
    pub flags: Vec<FlagHit>,
    pub creds: Vec<CredHit>,
    pub sqli: Vec<SqliFinding>,
    pub webshells: Vec<WebshellHit>,
    pub proto_files: Vec<ExtractedFile>,
    pub transcripts: Vec<PlaintextTranscript>,
    pub decode_chains: Vec<DecodeChainFinding>,
}

pub fn find_flags_in_text(text: &str, custom_prefix: Option<&str>) -> Vec<String> {
    let mut hits = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut prefixes: Vec<String> = DEFAULT_FLAG_PREFIXES.iter().map(|s| s.to_string()).collect();
    if let Some(cp) = custom_prefix {
        let clean = cp.trim().trim_end_matches('{').to_ascii_lowercase();
        if !clean.is_empty() && !prefixes.contains(&clean) {
            prefixes.insert(0, clean);
        }
    }
    for pref in &prefixes {
        let needle = format!("{}{{", pref);
        let mut start = 0usize;
        while let Some(rel) = lower[start..].find(&needle) {
            let abs = start + rel;
            // Avoid matching inside long random words if preceded by alpha,
            // while still allowing uppercase flag prefixes glued to lowercase/digit hashes (e.g. $M7C4n84UcFLAG{...}).
            if abs > 0 {
                let prev = lower.as_bytes()[abs - 1];
                let raw_prev = text.as_bytes()[abs - 1];
                let raw_first = text.as_bytes()[abs];
                let camel_glue = raw_first.is_ascii_uppercase() && !raw_prev.is_ascii_uppercase();
                if prev.is_ascii_alphanumeric() && prev != b'_' && !camel_glue {
                    start = abs + needle.len();
                    continue;
                }
            }
            if let Some(close_rel) = text[abs..].find('}') {
                let end = abs + close_rel + 1;
                if end - abs <= 180 {
                    let cand = &text[abs..end];
                    if !cand.contains('\n') && !cand.contains('\r') && cand.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                        hits.push(cand.to_string());
                    }
                }
            }
            start = abs + needle.len();
        }
    }
    hits
}

fn push_flag(
    seen_flags: &mut BTreeSet<String>,
    flags: &mut Vec<FlagHit>,
    val: String,
    source: &str,
    anchor: &str,
    chain: Vec<String>,
) {
    if seen_flags.insert(val.clone()) {
        flags.push(FlagHit {
            value: val,
            source: source.to_string(),
            anchor: anchor.to_string(),
            decode_chain: chain,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_text_for_flags(
    seen_flags: &mut BTreeSet<String>,
    flags: &mut Vec<FlagHit>,
    seen_chains: &mut BTreeSet<String>,
    decode_chains: &mut Vec<DecodeChainFinding>,
    custom_flag_prefix: Option<&str>,
    text: &str,
    source: &str,
    anchor: &str,
) {
    for f in find_flags_in_text(text, custom_flag_prefix) {
        push_flag(seen_flags, flags, f, source, anchor, Vec::new());
    }
    for tok in text.split(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | '&' | '=' | '"' | '\'' | ';' | ',' | '<' | '>' | '(' | ')' | ':' | '?')) {
        if tok.len() >= 12 && tok.len() <= 512 && decode_chains.len() < 40 {
            if let Some(hit) = auto_decode_chain(tok, 4) {
                if hit.flag_hit || hit.chain.len() >= 2 {
                    let key = format!("{}|{}", hit.chain.join(">"), hit.decoded);
                    if seen_chains.insert(key) {
                        if hit.flag_hit {
                            for f in find_flags_in_text(&hit.decoded, custom_flag_prefix) {
                                push_flag(seen_flags, flags, f, source, anchor, hit.chain.clone());
                            }
                        }
                        decode_chains.push(DecodeChainFinding {
                            source: source.to_string(),
                            anchor: anchor.to_string(),
                            chain: hit.chain,
                            decoded: hit.decoded,
                            flag_hit: hit.flag_hit,
                        });
                    }
                }
            }
        }
    }
}

pub fn run_ctf_hunts(
    net: &NetworkAnalysis,
    http: &HttpAnalysis,
    covert: &CovertReport,
    usb: &UsbAnalysis,
    forensics: &ForensicsReport,
    custom_key: Option<&str>,
    custom_flag_prefix: Option<&str>,
) -> CtfReport {
    let mut seen_flags: BTreeSet<String> = BTreeSet::new();
    let mut flags: Vec<FlagHit> = Vec::new();
    let mut decode_chains: Vec<DecodeChainFinding> = Vec::new();
    let mut seen_chains: BTreeSet<String> = BTreeSet::new();

    // 1. Creds, Webshells, Blind SQLi
    let mut creds = Vec::new();
    let mut webshells = Vec::new();
    extract_http_creds(http, &mut creds);
    detect_webshells(http, custom_key, &mut webshells);
    let sqli = solve_blind_sqli(http);

    // 2. FTP / SMTP / Telnet / IRC
    let (proto_files, transcripts, mut proto_creds) = extract_plaintext_protocols(net);
    creds.append(&mut proto_creds);

    // 3. Scan every decoded source for flags + auto-decode chains
    for s in &sqli {
        for f in find_flags_in_text(&s.reconstructed, custom_flag_prefix) {
            push_flag(&mut seen_flags, &mut flags, f, &format!("sqli_{}", s.mode), &s.endpoint, vec![format!("sqli_{}", s.mode)]);
        }
    }
    for w in &webshells {
        let fam = format!("webshell_{}", w.family);
        let anc = format!("{}#{}", w.stream_id, w.txn_id);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &w.req_decoded, &fam, &anc);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &w.res_decoded, &fam, &anc);
    }
    for d in &covert.dns_exfil {
        for f in find_flags_in_text(&d.decoded, custom_flag_prefix) {
            push_flag(&mut seen_flags, &mut flags, f, "dns_exfil", &d.base_domain, vec![d.encoding.clone()]);
        }
    }
    if let Some(ref icmp) = covert.icmp {
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &icmp.unique_payload_text, "icmp_payload", "icmp");
        if let Some(ref la) = icmp.length_as_ascii {
            scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, la, "icmp_length", "icmp");
        }
        if let Some(ref td) = icmp.ttl_decoded {
            scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, td, "icmp_ttl", "icmp");
        }
    }
    for ht in &covert.header_and_timing {
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &ht.decoded, &ht.kind, &ht.flow_anchor);
    }
    for kb in &usb.keyboards {
        for f in find_flags_in_text(&kb.replayed_text, custom_flag_prefix) {
            push_flag(&mut seen_flags, &mut flags, f, "usb_keyboard", &kb.endpoint, vec!["hid_replay".to_string()]);
        }
        for f in find_flags_in_text(&kb.raw_typed_text, custom_flag_prefix) {
            push_flag(&mut seen_flags, &mut flags, f, "usb_keyboard_raw", &kb.endpoint, vec!["hid_raw".to_string()]);
        }
    }
    for tx in &http.txns {
        let anchor = format!("{}#{}", tx.stream_id, tx.txn_id);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &tx.path, "http_path", &anchor);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&tx.req_body), "http_req", &anchor);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&tx.res_body), "http_res", &anchor);
        for up in &tx.uploads {
            if printable_ratio(&up.data) >= 0.8 {
                scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&up.data), "http_upload", &up.filename);
            }
        }
    }
    for rf in &http.range_files {
        if printable_ratio(&rf.data) >= 0.8 {
            scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&rf.data), "http_206_range", &rf.key);
        }
    }
    for pf in &proto_files {
        if printable_ratio(&pf.data) >= 0.8 {
            scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&pf.data), &pf.source, &pf.filename);
        }
    }
    for st in &net.streams {
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&st.c2s), "stream_c2s", &st.id);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &String::from_utf8_lossy(&st.s2c), "stream_s2c", &st.id);
    }
    // Deep forensics decoded sources (custom headers, delimited frames, Shiro payloads, Java class literals)
    for h in &forensics.suspicious_headers {
        if let Some(ref dv) = h.decoded_value {
            let anc = format!("{}#{}", h.stream_id, h.txn_id);
            scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, dv, "http_header_decoded", &anc);
        }
    }
    for fr in &forensics.decoded_frames {
        let anc = format!("{}#{}", fr.stream_id, fr.txn_id);
        scan_text_for_flags(&mut seen_flags, &mut flags, &mut seen_chains, &mut decode_chains, custom_flag_prefix, &fr.decoded, "http_frame_decoded", &anc);
    }
    for sr in &forensics.java_serialized {
        for s in &sr.strings {
            for f in find_flags_in_text(s, custom_flag_prefix) {
                push_flag(&mut seen_flags, &mut flags, f, "java_ser", &sr.sha256[..sr.sha256.len().min(12)], vec!["shiro_decrypt".to_string()]);
            }
        }
    }
    for jc in &forensics.java_classes {
        for s in &jc.string_literals {
            for f in find_flags_in_text(s, custom_flag_prefix) {
                push_flag(&mut seen_flags, &mut flags, f, "java_class", &jc.this_class, vec!["java_bytecode".to_string()]);
            }
        }
    }

    // Sort decode chains: flag hits first, then deeper chains
    decode_chains.sort_by(|a, b| {
        b.flag_hit
            .cmp(&a.flag_hit)
            .then_with(|| b.chain.len().cmp(&a.chain.len()))
            .then_with(|| a.anchor.cmp(&b.anchor))
    });

    CtfReport {
        flags,
        creds,
        sqli,
        webshells,
        proto_files,
        transcripts,
        decode_chains,
    }
}

fn extract_http_creds(http: &HttpAnalysis, out: &mut Vec<CredHit>) {
    for tx in &http.txns {
        if let Some(auth) = tx.req_headers.get("authorization") {
            let low = auth.to_ascii_lowercase();
            if low.starts_with("basic ") {
                if let Some(dec) = base64_decode(auth[6..].trim()) {
                    let s = String::from_utf8_lossy(&dec);
                    let (u, p) = s.split_once(':').unwrap_or((&s, ""));
                    out.push(CredHit {
                        protocol: "HTTP".to_string(),
                        stream_id: tx.stream_id.clone(),
                        kind: "basic_auth".to_string(),
                        username: u.to_string(),
                        secret: p.to_string(),
                    });
                }
            } else if low.starts_with("bearer ") {
                out.push(CredHit {
                    protocol: "HTTP".to_string(),
                    stream_id: tx.stream_id.clone(),
                    kind: "bearer".to_string(),
                    username: String::new(),
                    secret: auth[7..].trim().to_string(),
                });
            }
        }
        if !tx.req_body.is_empty() && tx.req_content_type.to_ascii_lowercase().contains("x-www-form-urlencoded") {
            let body = url_decode(&String::from_utf8_lossy(&tx.req_body));
            let (mut u, mut p) = (String::new(), String::new());
            for pair in body.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k.to_ascii_lowercase().as_str() {
                        "user" | "username" | "login" | "email" | "account" => u = v.to_string(),
                        "pass" | "password" | "pwd" | "passwd" => p = v.to_string(),
                        _ => {}
                    }
                }
            }
            if !u.is_empty() || !p.is_empty() {
                out.push(CredHit {
                    protocol: "HTTP".to_string(),
                    stream_id: tx.stream_id.clone(),
                    kind: "form_login".to_string(),
                    username: u,
                    secret: p,
                });
            }
        }
    }
}

// ---------------- Blind SQLi Solver ----------------
#[derive(Debug, Clone)]
struct SqliAttempt {
    pos: usize,
    op: &'static str,
    val: u8,
    len_bucket: (u16, usize, u64), // (status, body_len, body_hash_prefix)
    latency_ms: u64,
    has_sleep: bool,
}

fn parse_sqli_attempt(raw_text: &str) -> Option<(String, usize, &'static str, u8, bool)> {
    let decoded = url_decode(raw_text);
    let low = decoded.to_ascii_lowercase();
    let has_sleep = low.contains("sleep(") || low.contains("benchmark(") || low.contains("waitfor delay");

    // Locate substr/substring/mid call
    let fn_pos = low
        .find("substr(")
        .map(|p| (p, p + 7))
        .or_else(|| low.find("substring(").map(|p| (p, p + 10)))
        .or_else(|| low.find("mid(").map(|p| (p, p + 4)))?;
    let after_fn = &low[fn_pos.1..];

    // Find matching closing paren for substr(...)
    let mut depth = 1i32;
    let mut close_idx = None;
    let mut last_comma = None;
    let mut prev_comma = None;
    for (i, ch) in after_fn.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            ',' if depth == 1 => {
                prev_comma = last_comma;
                last_comma = Some(i);
            }
            _ => {}
        }
    }
    let close_idx = close_idx?;
    let inner = &after_fn[..close_idx];
    // Extract position integer: substr(expr, pos, 1) OR substr(expr, pos)
    let pos_slice = if let (Some(c1), Some(c2)) = (prev_comma, last_comma) {
        inner[c1 + 1..c2].trim()
    } else if let Some(c1) = last_comma {
        inner[c1 + 1..].trim()
    } else {
        return None;
    };
    let pos = pos_slice.split_whitespace().next()?.parse::<usize>().ok()?;
    if pos == 0 || pos > 256 { return None; }

    let expr_sig_end = prev_comma.or(last_comma).unwrap_or(0);
    let expr_sig = inner[..expr_sig_end].trim().to_string();

    // Look right after `substr(...)` (and optional wrapping `)`) for comparison operator & numeric/char value
    let mut tail = after_fn[close_idx + 1..].trim_start();
    while tail.starts_with(')') {
        tail = tail[1..].trim_start();
    }
    let (op, rest) = if let Some(r) = tail.strip_prefix(">=") {
        (">=", r)
    } else if let Some(r) = tail.strip_prefix("<=") {
        ("<=", r)
    } else if let Some(r) = tail.strip_prefix("!=") {
        ("!=", r)
    } else if let Some(r) = tail.strip_prefix("<>") {
        ("!=", r)
    } else if let Some(r) = tail.strip_prefix('>') {
        (">", r)
    } else if let Some(r) = tail.strip_prefix('<') {
        ("<", r)
    } else if let Some(r) = tail.strip_prefix('=') {
        ("=", r)
    } else {
        return None;
    };
    let rhs = rest.trim_start();
    let num_str: String = rhs.chars().take_while(|c| c.is_ascii_digit()).collect();
    let val = if let Ok(n) = num_str.parse::<u16>() {
        if (1..=127).contains(&n) { n as u8 } else { return None; }
    } else if (rhs.starts_with('\'') || rhs.starts_with('"')) && rhs.len() >= 3 {
        rhs.as_bytes()[1]
    } else {
        return None;
    };

    Some((expr_sig, pos, op, val, has_sleep))
}

fn solve_blind_sqli(http: &HttpAnalysis) -> Vec<SqliFinding> {
    let mut groups: BTreeMap<(String, String), Vec<SqliAttempt>> = BTreeMap::new();
    for tx in &http.txns {
        let endpoint = tx.path.split('?').next().unwrap_or(&tx.path).to_string();
        let req_text = format!(
            "{}\n{}",
            tx.path,
            String::from_utf8_lossy(&tx.req_body)
        );
        if let Some((sig, pos, op, val, has_sleep)) = parse_sqli_attempt(&req_text) {
            let h = sha256_hex(&tx.res_body);
            let h_u64 = u64::from_str_radix(&h[..16], 16).unwrap_or(0);
            groups.entry((endpoint, sig)).or_default().push(SqliAttempt {
                pos,
                op,
                val,
                len_bucket: (tx.status, tx.res_body.len(), h_u64),
                latency_ms: tx.latency_ms,
                has_sleep,
            });
        }
    }

    let mut findings = Vec::new();
    for ((endpoint, _sig), attempts) in groups {
        if attempts.len() < 4 {
            continue;
        }
        let sleep_ratio = attempts.iter().filter(|a| a.has_sleep).count() * 2 >= attempts.len();
        let mut lats: Vec<u64> = attempts.iter().map(|a| a.latency_ms).collect();
        lats.sort();
        let median_lat = lats[lats.len() / 2];
        let max_lat = *lats.last().unwrap_or(&0);
        let is_time_based = sleep_ratio || (max_lat >= 1000 && max_lat >= median_lat.saturating_mul(4).saturating_add(500));

        if is_time_based {
            let threshold = ((median_lat + max_lat) / 2).max(500);
            let (s, recovered) = reconstruct_from_truth(&attempts, |a| a.latency_ms >= threshold);
            if recovered >= 3 {
                findings.push(SqliFinding {
                    mode: "time".to_string(),
                    endpoint,
                    sample_count: attempts.len(),
                    reconstructed: s,
                    positions_recovered: recovered,
                    detail: format!("latency threshold={}ms (median={}ms, max={}ms)", threshold, median_lat, max_lat),
                });
            }
            continue;
        }

        // Boolean-based: cluster responses by (status, body_len, body_hash)
        let mut cluster_counts: BTreeMap<(u16, usize, u64), usize> = BTreeMap::new();
        for a in &attempts {
            *cluster_counts.entry(a.len_bucket).or_insert(0) += 1;
        }
        if cluster_counts.len() < 2 {
            continue;
        }
        let mut clusters: Vec<((u16, usize, u64), usize)> = cluster_counts.into_iter().collect();
        clusters.sort_by(|a, b| b.1.cmp(&a.1));
        let c0 = clusters[0].0;
        let c1 = clusters[1].0;

        let (s0, r0) = reconstruct_from_truth(&attempts, |a| a.len_bucket == c0);
        let (s1, r1) = reconstruct_from_truth(&attempts, |a| a.len_bucket == c1);

        // Pick whichever polarity yields more consistent printable positions
        let score = |s: &str, r: usize| -> i32 {
            let print_ok = s.bytes().filter(|&b| (0x20..=0x7e).contains(&b) && b != b'?').count() as i32;
            let flag_bonus = if crate::crypto::has_flag_prefix(s) { 500 } else { 0 };
            flag_bonus + print_ok * 3 + r as i32
        };
        let (best_s, best_r, best_c) = if score(&s1, r1) >= score(&s0, r0) {
            (s1, r1, c1)
        } else {
            (s0, r0, c0)
        };
        if best_r >= 3 {
            findings.push(SqliFinding {
                mode: "boolean".to_string(),
                endpoint,
                sample_count: attempts.len(),
                reconstructed: best_s,
                positions_recovered: best_r,
                detail: format!("true cluster status={} len={}", best_c.0, best_c.1),
            });
        }
    }
    findings
}

fn reconstruct_from_truth<F: Fn(&SqliAttempt) -> bool>(
    attempts: &[SqliAttempt],
    is_true: F,
) -> (String, usize) {
    let mut by_pos: BTreeMap<usize, (u8, u8, Option<u8>)> = BTreeMap::new(); // (lo, hi, exact)
    for a in attempts {
        let entry = by_pos.entry(a.pos).or_insert((32, 126, None));
        let t = is_true(a);
        match (a.op, t) {
            ("=", true) => entry.2 = Some(a.val),
            (">", true) => entry.0 = entry.0.max(a.val.saturating_add(1)),
            (">", false) => entry.1 = entry.1.min(a.val),
            (">=", true) => entry.0 = entry.0.max(a.val),
            (">=", false) => entry.1 = entry.1.min(a.val.saturating_sub(1)),
            ("<", true) => entry.1 = entry.1.min(a.val.saturating_sub(1)),
            ("<", false) => entry.0 = entry.0.max(a.val),
            ("<=", true) => entry.1 = entry.1.min(a.val),
            ("<=", false) => entry.0 = entry.0.max(a.val.saturating_add(1)),
            _ => {}
        }
    }
    if by_pos.is_empty() {
        return (String::new(), 0);
    }
    let max_pos = *by_pos.keys().next_back().unwrap();
    let mut out = String::new();
    let mut recovered = 0usize;
    for p in 1..=max_pos {
        if let Some(&(lo, hi, exact)) = by_pos.get(&p) {
            if let Some(ch) = exact {
                if (0x20..=0x7e).contains(&ch) {
                    out.push(ch as char);
                    recovered += 1;
                } else {
                    out.push('?');
                }
            } else if lo == hi && (0x20..=0x7e).contains(&lo) {
                out.push(lo as char);
                recovered += 1;
            } else {
                out.push('?');
            }
        } else {
            out.push('?');
        }
    }
    (out, recovered)
}

// ---------------- Webshell Detector & Decryptor ----------------
fn derive_key_candidates(custom_key: Option<&str>) -> Vec<(String, [u8; 16])> {
    let mut cands = Vec::new();
    let mut add = |label: &str, raw_pass: &str| {
        if raw_pass.len() == 16 && raw_pass.bytes().all(|b| b.is_ascii_hexdigit() || b.is_ascii_alphanumeric()) {
            let mut k = [0u8; 16];
            k.copy_from_slice(raw_pass.as_bytes());
            cands.push((format!("raw:{}", label), k));
        }
        let m = md5_hex(raw_pass.as_bytes());
        let mut mk = [0u8; 16];
        mk.copy_from_slice(&m.as_bytes()[..16]);
        cands.push((format!("md5({})[:16]", label), mk));
    };
    if let Some(ck) = custom_key {
        let t = ck.trim();
        if !t.is_empty() {
            add(t, t);
        }
    }
    add("rebeyond", "rebeyond"); // Behinder default e45e329feb5d925b
    add("pass", "pass");
    add("key", "key"); // Godzilla common default
    add("cmd", "cmd");
    add("secret", "secret");
    add("123456", "123456");
    cands
}

fn try_aes_behinder_blob(raw_b64: &str, keys: &[(String, [u8; 16])]) -> Option<(String, String)> {
    let cleaned = raw_b64.trim();
    if cleaned.len() < 20 { return None; }
    let cipher = base64_decode(cleaned)?;
    if cipher.is_empty() || cipher.len() % 16 != 0 { return None; }
    let zero_iv = [0u8; 16];

    for (label, key) in keys {
        // Try ECB
        if let Some(plain) = aes128_ecb_decrypt(&cipher, key) {
            if let Some(text) = format_behinder_plain(&plain) {
                return Some((label.clone(), text));
            }
        }
        // Try CBC (IV=0)
        if let Some(plain) = aes128_cbc_decrypt(&cipher, key, &zero_iv) {
            if let Some(text) = format_behinder_plain(&plain) {
                return Some((format!("{}+cbc", label), text));
            }
        }
        // Try CBC (first 16 bytes as IV)
        if cipher.len() >= 32 {
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&cipher[..16]);
            if let Some(plain) = aes128_cbc_decrypt(&cipher[16..], key, &iv) {
                if let Some(text) = format_behinder_plain(&plain) {
                    return Some((format!("{}+cbc_iv", label), text));
                }
            }
        }
    }
    None
}

fn format_behinder_plain(plain: &[u8]) -> Option<String> {
    if plain.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return Some(format!("[Java class payload {} bytes]", plain.len()));
    }
    if printable_ratio(plain) < 0.85 {
        return None;
    }
    let s = String::from_utf8_lossy(plain).to_string();
    // Behinder JSON response often base64-encodes `msg` field
    if s.contains("\"status\"") && s.contains("\"msg\"") {
        if let Some(pos) = s.find("\"msg\"") {
            let rest = &s[pos + 5..];
            if let Some(q1) = rest.find('"') {
                let after = &rest[q1 + 1..];
                if let Some(q2) = after.find('"') {
                    let b64 = &after[..q2];
                    if let Some(dec) = base64_decode(b64) {
                        if printable_ratio(&dec) >= 0.85 {
                            return Some(format!("{} | decoded_msg={}", s, String::from_utf8_lossy(&dec)));
                        }
                    }
                }
            }
        }
    }
    Some(s)
}

fn try_godzilla_xor_or_aes(raw: &str, keys: &[(String, [u8; 16])]) -> Option<(String, String)> {
    let trimmed = raw.trim();
    // Check 16-hex prefix + base64 + 16-hex suffix framing
    let inner_b64 = if trimmed.len() >= 48
        && trimmed[..16].bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed[trimmed.len() - 16..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        &trimmed[16..trimmed.len() - 16]
    } else {
        trimmed
    };
    let cipher = base64_decode(inner_b64)?;
    if cipher.is_empty() { return None; }

    for (label, key) in keys {
        // 1. Godzilla XOR keystream: byte[i] ^ key[(i + 1) & 15] or key[i & 15]
        for shift in [1usize, 0usize] {
            let mut plain = vec![0u8; cipher.len()];
            for (i, &b) in cipher.iter().enumerate() {
                plain[i] = b ^ key[(i + shift) & 15];
            }
            if plain.starts_with(&[0x1f, 0x8b, 0x08]) {
                if let Ok(gz) = inflate_gzip(&plain, MAX_DECOMPRESSED_BYTES.min(256 * 1024)) {
                    if printable_ratio(&gz) >= 0.8 {
                        return Some((format!("{}+xor_gz", label), String::from_utf8_lossy(&gz).to_string()));
                    }
                }
            } else if plain.len() >= 6 && printable_ratio(&plain) >= 0.9 && (plain.starts_with(b"<?php") || crate::crypto::has_flag_prefix(&String::from_utf8_lossy(&plain)) || plain.starts_with(b"ok")) {
                return Some((format!("{}+xor", label), String::from_utf8_lossy(&plain).to_string()));
            }
        }
        // 2. Godzilla AES-128-ECB + optional gzip
        if cipher.len() % 16 == 0 {
            if let Some(dec) = aes128_ecb_decrypt(&cipher, key) {
                if dec.starts_with(&[0x1f, 0x8b, 0x08]) {
                    if let Ok(gz) = inflate_gzip(&dec, MAX_DECOMPRESSED_BYTES.min(256 * 1024)) {
                        if printable_ratio(&gz) >= 0.8 {
                            return Some((format!("{}+aes_gz", label), String::from_utf8_lossy(&gz).to_string()));
                        }
                    }
                } else if printable_ratio(&dec) >= 0.85 {
                    let s = String::from_utf8_lossy(&dec).to_string();
                    if s.contains("<?php") || s.contains("eval") || s.contains("flag") || s.contains("CTF") || s.contains("echo") || s.contains("cmd") {
                        return Some((format!("{}+aes", label), s));
                    }
                }
            }
        }
    }
    None
}

fn detect_webshells(http: &HttpAnalysis, custom_key: Option<&str>, out: &mut Vec<WebshellHit>) {
    let keys = derive_key_candidates(custom_key);

    for tx in &http.txns {
        let req_str = String::from_utf8_lossy(&tx.req_body).to_string();
        let res_str = String::from_utf8_lossy(&tx.res_body).to_string();
        let req_dec_url = url_decode(&req_str);
        let req_low = req_dec_url.to_ascii_lowercase();

        // 1. AntSword (蚁剑)
        if req_low.contains("@ini_set(\"display_errors\",\"0\")")
            || req_low.contains("@ini_set('display_errors','0')")
            || (req_low.contains("base64_decode") && (req_low.contains("eval(") || req_low.contains("assert(")) && req_str.contains('&'))
        {
            let mut decoded_parts = Vec::new();
            for pair in req_str.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let dv = url_decode(v);
                    // Try full base64 first; if not printable, strip 2-char AntSword random prefix and retry.
                    let mut best = dv.clone();
                    let full_ok = base64_decode(&dv).filter(|b| printable_ratio(b) >= 0.85);
                    if let Some(b) = full_ok {
                        best = String::from_utf8_lossy(&b).to_string();
                    } else if dv.len() > 10 {
                        if let Some(b) = base64_decode(&dv[2..]).filter(|b| printable_ratio(b) >= 0.85) {
                            best = String::from_utf8_lossy(&b).to_string();
                        }
                    }
                    decoded_parts.push(format!("{}={}", k, best));
                }
            }
            out.push(WebshellHit {
                family: "antsword".to_string(),
                stream_id: tx.stream_id.clone(),
                txn_id: tx.txn_id.clone(),
                path: tx.path.clone(),
                key_used: None,
                req_decoded: decoded_parts.join(" | "),
                res_decoded: res_str.trim().to_string(),
            });
            continue;
        }

        // 2. Behinder (冰蝎) — raw base64 POST body (no `k=v` form separator) decrypts cleanly via AES-128
        let trimmed_req = req_str.trim();
        let trimmed_res = res_str.trim();
        let has_godzilla_frame = trimmed_res.len() >= 48
            && trimmed_res[..16].bytes().all(|b| b.is_ascii_hexdigit())
            && trimmed_res[trimmed_res.len() - 16..].bytes().all(|b| b.is_ascii_hexdigit());
        if !has_godzilla_frame
            && tx.method == "POST"
            && !trimmed_req.is_empty()
            && !trimmed_req.contains('&')
            && (!trimmed_req.contains('=') || trimmed_req.ends_with('='))
        {
            let req_b = try_aes_behinder_blob(trimmed_req, &keys);
            let res_b = try_aes_behinder_blob(trimmed_res, &keys);
            if req_b.is_some() || res_b.is_some() {
                let k = req_b.as_ref().or(res_b.as_ref()).map(|(l, _)| l.clone());
                out.push(WebshellHit {
                    family: "behinder".to_string(),
                    stream_id: tx.stream_id.clone(),
                    txn_id: tx.txn_id.clone(),
                    path: tx.path.clone(),
                    key_used: k,
                    req_decoded: req_b.map(|(_, s)| s).unwrap_or_default(),
                    res_decoded: res_b.map(|(_, s)| s).unwrap_or_default(),
                });
                continue;
            }
        }

        // 3. Godzilla (哥斯拉) — 16-hex framed response or XOR/AES+gzip payload
        let req_g = if req_dec_url.contains('=') {
            req_dec_url.split('&').find_map(|pair| {
                pair.split_once('=').and_then(|(_, v)| try_godzilla_xor_or_aes(v, &keys))
            })
        } else {
            try_godzilla_xor_or_aes(&req_dec_url, &keys)
        };
        let res_g = try_godzilla_xor_or_aes(&res_str, &keys);
        if has_godzilla_frame && (req_g.is_some() || res_g.is_some()) || (req_g.is_some() && res_g.is_some()) {
            let k = req_g.as_ref().or(res_g.as_ref()).map(|(l, _)| l.clone());
            out.push(WebshellHit {
                family: "godzilla".to_string(),
                stream_id: tx.stream_id.clone(),
                txn_id: tx.txn_id.clone(),
                path: tx.path.clone(),
                key_used: k,
                req_decoded: req_g.map(|(_, s)| s).unwrap_or_else(|| req_str.clone()),
                res_decoded: res_g.map(|(_, s)| s).unwrap_or_else(|| res_str.clone()),
            });
            continue;
        }

        // 4. Generic PHP/JSP/CMD one-liner
        let combined_low = format!("{}\n{}", tx.path, req_dec_url).to_ascii_lowercase();
        if ["eval(", "system(", "passthru(", "shell_exec(", "php://filter", "php://input", "cmd="]
            .iter()
            .any(|sig| combined_low.contains(sig))
        {
            out.push(WebshellHit {
                family: "generic".to_string(),
                stream_id: tx.stream_id.clone(),
                txn_id: tx.txn_id.clone(),
                path: tx.path.clone(),
                key_used: None,
                req_decoded: url_decode(&format!("{} {}", tx.path, req_str)),
                res_decoded: res_str.trim().chars().take(512).collect(),
            });
            continue;
        }

        // 5. Suspected encrypted webshell (un-decrypted 16-hex frame or large Base64 POST body)
        if has_godzilla_frame
            || (tx.method == "POST"
                && !trimmed_req.contains('&')
                && (!trimmed_req.contains('=') || trimmed_req.ends_with('='))
                && trimmed_req.len() >= 64
                && base64_decode(trimmed_req).is_some())
        {
            out.push(WebshellHit {
                family: "suspected_encrypted".to_string(),
                stream_id: tx.stream_id.clone(),
                txn_id: tx.txn_id.clone(),
                path: tx.path.clone(),
                key_used: None,
                req_decoded: format!(
                    "[未解密密文 {} 字节] 默认字典未命中，请尝试自定义 --key",
                    trimmed_req.len()
                ),
                res_decoded: res_str.trim().chars().take(256).collect(),
            });
        }
    }
}

// ---------------- FTP / SMTP / Telnet / IRC ----------------
fn parse_pasv_port(line: &str) -> Option<u16> {
    let start = line.find('(')?;
    let end = line[start + 1..].find(')')?;
    let parts: Vec<&str> = line[start + 1..start + 1 + end].split(',').collect();
    if parts.len() != 6 { return None; }
    let p1 = parts[4].trim().parse::<u16>().ok()?;
    let p2 = parts[5].trim().parse::<u16>().ok()?;
    Some((p1 << 8) | p2)
}

fn strip_telnet_iac(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0usize;
    while i < buf.len() {
        if buf[i] == 0xff && i + 1 < buf.len() {
            let cmd = buf[i + 1];
            if matches!(cmd, 0xfb..=0xfe) && i + 2 < buf.len() {
                i += 3;
                continue;
            }
            if cmd == 0xfa {
                while i < buf.len() && !(buf[i] == 0xff && i + 1 < buf.len() && buf[i + 1] == 0xf0) {
                    i += 1;
                }
                i = (i + 2).min(buf.len());
                continue;
            }
            i += 2;
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    out
}

fn extract_plaintext_protocols(
    net: &NetworkAnalysis,
) -> (Vec<ExtractedFile>, Vec<PlaintextTranscript>, Vec<CredHit>) {
    let mut files = Vec::new();
    let mut transcripts = Vec::new();
    let mut creds = Vec::new();

    for st in &net.streams {
        if st.proto != TransportProto::Tcp {
            continue;
        }
        let c2s_txt = String::from_utf8_lossy(&st.c2s);
        let s2c_txt = String::from_utf8_lossy(&st.s2c);

        // FTP control channel
        if st.server_port == 21 || (c2s_txt.contains("USER ") && c2s_txt.contains("PASS ")) {
            let mut last_user = String::new();
            let mut filenames = Vec::new();
            for line in c2s_txt.lines() {
                let t = line.trim();
                if let Some(u) = t.strip_prefix("USER ") {
                    last_user = u.trim().to_string();
                } else if let Some(p) = t.strip_prefix("PASS ") {
                    creds.push(CredHit {
                        protocol: "FTP".to_string(),
                        stream_id: st.id.clone(),
                        kind: "user_pass".to_string(),
                        username: last_user.clone(),
                        secret: p.trim().to_string(),
                    });
                } else if let Some(f) = t.strip_prefix("RETR ").or_else(|| t.strip_prefix("STOR ")) {
                    filenames.push(f.trim().to_string());
                }
            }
            let mut pasv_ports = Vec::new();
            for line in s2c_txt.lines() {
                if line.starts_with("227 ") {
                    if let Some(port) = parse_pasv_port(line) {
                        pasv_ports.push(port);
                    }
                }
            }
            for (idx, port) in pasv_ports.iter().enumerate() {
                if let Some(ds) = net.streams.iter().find(|s| s.proto == TransportProto::Tcp && (s.server_port == *port || s.client_port == *port)) {
                    let payload = if !ds.s2c.is_empty() { &ds.s2c } else { &ds.c2s };
                    if !payload.is_empty() {
                        let fname = filenames.get(idx).cloned().unwrap_or_else(|| format!("ftp_data_{}.bin", port));
                        files.push(ExtractedFile {
                            source: "ftp".to_string(),
                            stream_id: ds.id.clone(),
                            filename: fname,
                            content_type: "application/octet-stream".to_string(),
                            sha256: sha256_hex(payload),
                            data: payload.clone(),
                        });
                    }
                }
            }
            transcripts.push(PlaintextTranscript {
                protocol: "ftp".to_string(),
                stream_id: st.id.clone(),
                summary: format!("user={} files={}", last_user, filenames.join(",")),
                text: format!("{}\n---\n{}", c2s_txt.trim(), s2c_txt.trim()),
            });
        }
        // SMTP
        else if st.server_port == 25 || st.server_port == 587 || (c2s_txt.contains("MAIL FROM:") && c2s_txt.contains("DATA")) {
            let mut att_count = 0usize;
            if let Some(data_pos) = c2s_txt.find("\r\nDATA\r\n").or_else(|| c2s_txt.find("\nDATA\n")) {
                let body_all = &c2s_txt[data_pos..];
                extract_mime_attachments(body_all, &st.id, &mut att_count, &mut files);
            }
            transcripts.push(PlaintextTranscript {
                protocol: "smtp".to_string(),
                stream_id: st.id.clone(),
                summary: format!("{} attachment(s)", att_count),
                text: c2s_txt.trim().chars().take(1500).collect(),
            });
        }
        // Telnet
        else if st.server_port == 23 {
            let c_clean = String::from_utf8_lossy(&strip_telnet_iac(&st.c2s)).to_string();
            let s_clean = String::from_utf8_lossy(&strip_telnet_iac(&st.s2c)).to_string();
            transcripts.push(PlaintextTranscript {
                protocol: "telnet".to_string(),
                stream_id: st.id.clone(),
                summary: format!("c2s={}B s2c={}B", c_clean.len(), s_clean.len()),
                text: format!("{}\n{}", c_clean.trim(), s_clean.trim()),
            });
        }
        // IRC
        else if st.server_port == 6667 || c2s_txt.contains("PRIVMSG ") || s2c_txt.contains("PRIVMSG ") {
            let lines: Vec<&str> = c2s_txt
                .lines()
                .chain(s2c_txt.lines())
                .filter(|l| l.contains("PRIVMSG") || l.contains("NOTICE") || l.contains("JOIN") || l.starts_with("PASS "))
                .collect();
            if !lines.is_empty() {
                transcripts.push(PlaintextTranscript {
                    protocol: "irc".to_string(),
                    stream_id: st.id.clone(),
                    summary: format!("{} message line(s)", lines.len()),
                    text: lines.join("\n"),
                });
            }
        }
    }

    (files, transcripts, creds)
}

fn extract_mime_attachments(
    body_all: &str,
    stream_id: &str,
    att_count: &mut usize,
    files: &mut Vec<ExtractedFile>,
) {
    let low = body_all.to_ascii_lowercase();
    let Some(bpos) = low.find("boundary=") else {
        return;
    };
    let mut bnd = body_all[bpos + 9..].lines().next().unwrap_or("").trim();
    if let Some(semi) = bnd.find(';') { bnd = &bnd[..semi]; }
    bnd = bnd.trim_matches('"').trim();
    if bnd.is_empty() { return; }
    let delim = format!("--{}", bnd);
    let raw = body_all.as_bytes();
    let dbytes = delim.as_bytes();
    let mut cur = 0usize;
    while let Some(rel) = find_subslice(&raw[cur..], dbytes) {
        let pstart = cur + rel + dbytes.len();
        if raw[pstart..].starts_with(b"--") { break; }
        let after = if raw[pstart..].starts_with(b"\r\n") { pstart + 2 } else if raw[pstart..].starts_with(b"\n") { pstart + 1 } else { pstart };
        let Some(nrel) = find_subslice(&raw[after..], dbytes) else { break; };
        let part = &body_all[after..after + nrel];
        cur = after + nrel;

        let (hdr, content) = if let Some(p) = part.find("\r\n\r\n") {
            (&part[..p], &part[p + 4..])
        } else if let Some(p) = part.find("\n\n") {
            (&part[..p], &part[p + 2..])
        } else {
            continue;
        };
        let hdr_low = hdr.to_ascii_lowercase();
        let mut fname = None;
        for line in hdr.lines() {
            let l = line.to_ascii_lowercase();
            if let Some(fp) = l.find("filename=").or_else(|| l.find("name=")) {
                let offset = if l[fp..].starts_with("filename=") { 9 } else { 5 };
                let mut v = line[fp + offset..].trim();
                if let Some(semi) = v.find(';') { v = &v[..semi]; }
                let clean = v.trim_matches('"').trim();
                if !clean.is_empty() { fname = Some(clean.to_string()); }
            }
        }
        if let Some(f) = fname {
            let data = if hdr_low.contains("base64") {
                base64_decode(content.trim()).unwrap_or_else(|| content.as_bytes().to_vec())
            } else if hdr_low.contains("quoted-printable") {
                quoted_printable_decode(content.trim())
            } else {
                content.trim().as_bytes().to_vec()
            };
            if !data.is_empty() {
                *att_count += 1;
                files.push(ExtractedFile {
                    source: "smtp".to_string(),
                    stream_id: stream_id.to_string(),
                    filename: f,
                    content_type: "application/octet-stream".to_string(),
                    sha256: sha256_hex(&data),
                    data,
                });
            }
        }
    }
}
