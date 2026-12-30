//! Magic-byte file carving across HTTP bodies, uploads, HTTP 206 Range files, FTP/SMTP, and raw streams.

use std::collections::BTreeSet;

use crate::crypto::sha256_hex;
use crate::ctf_hunt::CtfReport;
use crate::deflate::inflate_gzip_with_consumed;
use crate::forensics::{is_valid_java_class_header, ForensicsReport};
use crate::http::{find_subslice, HttpAnalysis};
use crate::net::NetworkAnalysis;
use crate::MAX_DECOMPRESSED_BYTES;

#[derive(Debug, Clone)]
pub struct CarvedObject {
    pub id: String,
    pub source: String,
    pub anchor: String,
    pub suggested_name: String,
    pub format: String,
    pub data: Vec<u8>,
    pub sha256: String,
}

const SIGNATURES: &[(&[u8], &str, &str)] = &[
    (&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], "png", "png"),
    (&[0xff, 0xd8, 0xff], "jpg", "jpeg"),
    (b"GIF89a", "gif", "gif"),
    (b"GIF87a", "gif", "gif"),
    (&[0x50, 0x4b, 0x03, 0x04], "zip", "zip"),
    (b"%PDF-", "pdf", "pdf"),
    (&[0x1f, 0x8b, 0x08], "gz", "gzip"),
    (&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], "7z", "7z"),
    (&[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], "rar", "rar"),
    (&[0x7f, 0x45, 0x4c, 0x46], "elf", "elf"),
    (b"SQLite format 3\0", "sqlite", "sqlite"),
    (&[0xd4, 0xc3, 0xb2, 0xa1], "pcap", "pcap"),
    (&[0xa1, 0xb2, 0xc3, 0xd4], "pcap", "pcap"),
    (&[0xca, 0xfe, 0xba, 0xbe], "class", "java_class"),
    (&[0xac, 0xed, 0x00, 0x05], "ser", "java_ser"),
];

pub fn detect_magic(data: &[u8]) -> Option<(&'static str, &'static str)> {
    for &(magic, ext, fmt) in SIGNATURES {
        if data.starts_with(magic) {
            if fmt == "java_class" && !is_valid_java_class_header(data) {
                continue;
            }
            return Some((ext, fmt));
        }
    }
    None
}

fn trim_end(slice: &[u8], fmt: &str) -> usize {
    match fmt {
        "png" => find_subslice(slice, b"IEND\xaeB`\x82").map(|p| p + 8).unwrap_or(slice.len()),
        "jpeg" => find_subslice(slice, &[0xff, 0xd9]).map(|p| p + 2).unwrap_or(slice.len()),
        "gif" => slice.iter().rposition(|&b| b == 0x3b).map(|p| p + 1).unwrap_or(slice.len()),
        "zip" => {
            if let Some(p) = find_subslice(slice, &[0x50, 0x4b, 0x05, 0x06]) {
                if p + 22 <= slice.len() {
                    let clen = u16::from_le_bytes([slice[p + 20], slice[p + 21]]) as usize;
                    return (p + 22 + clen).min(slice.len());
                }
            }
            slice.len()
        }
        "pdf" => find_subslice(slice, b"%%EOF").map(|p| (p + 5).min(slice.len())).unwrap_or(slice.len()),
        "gzip" => {
            if let Ok((_, consumed)) = inflate_gzip_with_consumed(slice, MAX_DECOMPRESSED_BYTES) {
                consumed.min(slice.len())
            } else {
                slice.len()
            }
        }
        _ => slice.len(),
    }
}

fn sanitize_flat(raw: &str, idx: usize, fallback_ext: &str) -> String {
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
    if s.is_empty() {
        format!("carved_{:02}.{}", idx, fallback_ext)
    } else {
        s.chars().take(96).collect()
    }
}

fn push_unique(
    out: &mut Vec<CarvedObject>,
    seen: &mut BTreeSet<String>,
    idx: &mut usize,
    source: &str,
    anchor: &str,
    raw_name: Option<&str>,
    fmt: &str,
    ext: &str,
    data: &[u8],
) {
    if data.is_empty() || out.len() >= 32 {
        return;
    }
    let h = sha256_hex(data);
    if seen.insert(h.clone()) {
        *idx += 1;
        let name = match raw_name {
            Some(n) => sanitize_flat(n, *idx, ext),
            None => format!("carved_{:02}_{}.{}", *idx, source, ext),
        };
        out.push(CarvedObject {
            id: format!("carve:{}", *idx),
            source: source.to_string(),
            anchor: anchor.to_string(),
            suggested_name: name,
            format: fmt.to_string(),
            data: data.to_vec(),
            sha256: h,
        });
    }
}

fn scan_buf(
    out: &mut Vec<CarvedObject>,
    seen: &mut BTreeSet<String>,
    idx: &mut usize,
    source: &str,
    anchor: &str,
    buf: &[u8],
) {
    if buf.len() < 12 || out.len() >= 32 {
        return;
    }
    for &(magic, ext, fmt) in SIGNATURES {
        let mut start = 0usize;
        while let Some(rel) = find_subslice(&buf[start..], magic) {
            let pos = start + rel;
            let slice = &buf[pos..];
            if fmt == "java_class" && !is_valid_java_class_header(slice) {
                start = pos + magic.len();
                continue;
            }
            let end = trim_end(slice, fmt);
            if end >= magic.len() + 4 {
                push_unique(out, seen, idx, source, anchor, None, fmt, ext, &slice[..end]);
            }
            start = pos + end.max(magic.len());
            if start >= buf.len() || out.len() >= 32 {
                break;
            }
        }
    }
}

pub fn carve_all(
    net: &NetworkAnalysis,
    http: &HttpAnalysis,
    ctf: &CtfReport,
    forensics: &ForensicsReport,
) -> Vec<CarvedObject> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut idx = 0usize;

    // 0. Decoded binary artifacts from deep forensics (Java .class from b64 params, Shiro decrypted .ser)
    for art in &forensics.artifacts {
        let anc = format!("{}#{}", art.stream_id, art.txn_id);
        push_unique(
            &mut out,
            &mut seen,
            &mut idx,
            &art.source,
            &anc,
            Some(&art.suggested_name),
            &art.format,
            &art.ext,
            &art.data,
        );
    }

    // 1. Direct HTTP multipart uploads
    for up in &http.uploads {
        let (ext, fmt) = detect_magic(&up.data).unwrap_or(("bin", "bin"));
        push_unique(&mut out, &mut seen, &mut idx, "upload", &up.stream_id, Some(&up.filename), fmt, ext, &up.data);
    }

    // 2. HTTP 206 Range reassembled files
    for rf in &http.range_files {
        let (ext, fmt) = detect_magic(&rf.data).unwrap_or(("bin", "bin"));
        let rname = format!("range_{:02}.{}", idx + 1, ext);
        push_unique(&mut out, &mut seen, &mut idx, "range206", &rf.key, Some(&rname), fmt, ext, &rf.data);
    }

    // 3. FTP / SMTP extracted files
    for pf in &ctf.proto_files {
        let (ext, fmt) = detect_magic(&pf.data).unwrap_or(("bin", "bin"));
        push_unique(&mut out, &mut seen, &mut idx, &pf.source, &pf.stream_id, Some(&pf.filename), fmt, ext, &pf.data);
    }

    // 4. Carve inside HTTP bodies and raw streams
    for tx in &http.txns {
        let anc = format!("{}#{}", tx.stream_id, tx.txn_id);
        scan_buf(&mut out, &mut seen, &mut idx, "http_res", &anc, &tx.res_body);
        scan_buf(&mut out, &mut seen, &mut idx, "http_req", &anc, &tx.req_body);
    }
    for st in &net.streams {
        scan_buf(&mut out, &mut seen, &mut idx, "stream", &st.id, &st.c2s);
        scan_buf(&mut out, &mut seen, &mut idx, "stream", &st.id, &st.s2c);
    }

    out
}
