//! DNS exfil reassembler, ICMP covert analyzer, IP TTL 2-bit covert, port knocking, and timing covert channels.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{base32_decode, base64_decode, hex_decode, printable_ratio};
use crate::net::{L4Info, NetworkAnalysis, TCP_SYN};

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub packet_index: usize,
    pub is_response: bool,
    pub qname: String,
    pub qtype: String,
    pub answers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DnsExfilResult {
    pub base_domain: String,
    pub unique_labels: usize,
    pub concatenated: String,
    pub encoding: String,
    pub decoded: String,
}

#[derive(Debug, Clone)]
pub struct IcmpCovertResult {
    pub packet_count: usize,
    pub unique_payload_text: String,
    pub length_as_ascii: Option<String>,
    pub ttl_sequence: Vec<u8>,
    pub seq_sequence: Vec<u16>,
    pub ttl_decoded: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HeaderCovertResult {
    pub kind: String, // "ttl_2bit" | "port_knocking" | "timing_binary"
    pub flow_anchor: String,
    pub sample_count: usize,
    pub decoded: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CovertReport {
    pub dns_records: Vec<DnsRecord>,
    pub dns_exfil: Vec<DnsExfilResult>,
    pub icmp: Option<IcmpCovertResult>,
    pub header_and_timing: Vec<HeaderCovertResult>,
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next_pos = None;
    let mut jumps = 0usize;
    loop {
        if pos >= msg.len() { return None; }
        let len = msg[pos];
        if len == 0 {
            if next_pos.is_none() { next_pos = Some(pos + 1); }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() { return None; }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if next_pos.is_none() { next_pos = Some(pos + 2); }
            jumps += 1;
            if jumps > 32 { return None; }
            pos = ptr;
        } else {
            let l = len as usize;
            pos += 1;
            if pos + l > msg.len() { return None; }
            labels.push(String::from_utf8_lossy(&msg[pos..pos + l]).to_string());
            pos += l;
        }
    }
    Some((labels.join("."), next_pos.unwrap_or(pos)))
}

fn parse_dns(msg: &[u8], pkt_index: usize) -> Option<DnsRecord> {
    if msg.len() < 12 { return None; }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qdcount == 0 || qdcount > 64 { return None; }
    let (qname, after_q) = read_dns_name(msg, 12)?;
    if after_q + 4 > msg.len() { return None; }
    let qt = u16::from_be_bytes([msg[after_q], msg[after_q + 1]]);
    let qtype = match qt {
        1 => "A", 2 => "NS", 5 => "CNAME", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA",
        _ => "OTHER",
    }.to_string();
    let mut pos = after_q + 4;
    let mut answers = Vec::new();
    for _ in 0..ancount.min(8) {
        let Some((_, np)) = read_dns_name(msg, pos) else { break; };
        if np + 10 > msg.len() { break; }
        let rtype = u16::from_be_bytes([msg[np], msg[np + 1]]);
        let rdlen = u16::from_be_bytes([msg[np + 8], msg[np + 9]]) as usize;
        let rs = np + 10;
        if rs + rdlen > msg.len() { break; }
        let rd = &msg[rs..rs + rdlen];
        match rtype {
            1 if rdlen == 4 => answers.push(format!("{}.{}.{}.{}", rd[0], rd[1], rd[2], rd[3])),
            16 if !rd.is_empty() => {
                let tl = (rd[0] as usize).min(rdlen - 1);
                answers.push(String::from_utf8_lossy(&rd[1..1 + tl]).to_string());
            }
            _ => {}
        }
        pos = rs + rdlen;
    }
    Some(DnsRecord { packet_index: pkt_index, is_response, qname, qtype, answers })
}

fn is_standard_icmp_payload(p: &[u8]) -> bool {
    if p.starts_with(b"abcdefghijklmnopqrstuvw") { return true; }
    if p.len() >= 16 && p[0] == 0x10 && p[1] == 0x11 && p[2] == 0x12 && p[3] == 0x13 { return true; }
    false
}

fn decode_2bit_ttl(ttls: &[u8]) -> Option<String> {
    if ttls.len() < 16 { return None; }
    let valid_63 = ttls.iter().all(|&t| matches!(t, 63 | 127 | 191 | 255));
    let valid_64 = ttls.iter().all(|&t| matches!(t, 64 | 128 | 192 | 255));
    if !valid_63 && !valid_64 { return None; }
    let uniq_ttls: BTreeSet<u8> = ttls.iter().copied().collect();
    if uniq_ttls.len() < 2 { return None; }
    let mut bits = Vec::with_capacity(ttls.len() * 2);
    for &t in ttls {
        let sym = match t {
            63 | 64 => 0u8,
            127 | 128 => 1u8,
            191 | 192 => 2u8,
            255 => 3u8,
            _ => return None,
        };
        bits.push((sym >> 1) & 1);
        bits.push(sym & 1);
    }
    let mut out = Vec::new();
    for ch in bits.chunks_exact(8) {
        let mut byte = 0u8;
        for &b in ch {
            byte = (byte << 1) | b;
        }
        if byte == 0 { break; }
        out.push(byte);
    }
    let uniq_bytes: BTreeSet<u8> = out.iter().copied().collect();
    if out.len() >= 4 && uniq_bytes.len() >= 3 && printable_ratio(&out) >= 0.85 {
        Some(String::from_utf8_lossy(&out).to_string())
    } else {
        None
    }
}

fn try_decode_timing_bits(deltas_ms: &[u64]) -> Option<(String, String)> {
    if deltas_ms.len() < 16 { return None; }
    let mut sorted = deltas_ms.to_vec();
    sorted.sort();
    let p20 = sorted[sorted.len() / 5];
    let p80 = sorted[(sorted.len() * 4) / 5];
    if p80 < p20.saturating_mul(2).saturating_add(30) {
        return None;
    }
    let threshold = (p20 + p80) / 2;
    let bits: Vec<u8> = deltas_ms.iter().map(|&d| if d >= threshold { 1 } else { 0 }).collect();

    // Try both 8-bit and 7-bit, both normal and inverted polarity
    for width in [8usize, 7usize] {
        for invert in [false, true] {
            let mut bytes = Vec::new();
            for chunk in bits.chunks_exact(width) {
                let mut val = 0u8;
                for &b in chunk {
                    let bit = if invert { b ^ 1 } else { b };
                    val = (val << 1) | bit;
                }
                if val == 0 { break; }
                bytes.push(val);
            }
            if bytes.len() >= 2 && bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                let s = String::from_utf8_lossy(&bytes).to_string();
                let desc = format!("{}bit threshold={}ms low={}ms high={}ms inv={}", width, threshold, p20, p80, invert);
                return Some((s, desc));
            }
        }
    }
    None
}

fn base_domain_of(qname: &str) -> Option<(String, Vec<String>)> {
    let labels: Vec<&str> = qname.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 3 {
        return None;
    }
    // Group by last 3 labels if subdomain depth >= 4 (e.g. hex.exfil.evil.com -> exfil.evil.com), else last 2.
    let keep = if labels.len() >= 4 { 3 } else { 2 };
    let base = labels[labels.len() - keep..].join(".").to_ascii_lowercase();
    let subs: Vec<String> = labels[..labels.len() - keep].iter().map(|s| s.to_string()).collect();
    Some((base, subs))
}

fn try_decode_concat(s: &str) -> Option<(&'static str, String)> {
    let clean: String = s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')).collect();
    if clean.len() >= 8 && clean.len() % 2 == 0 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Some(bytes) = hex_decode(&clean) {
            if printable_ratio(&bytes) >= 0.85 {
                return Some(("hex", String::from_utf8_lossy(&bytes).to_string()));
            }
        }
    }
    if clean.len() >= 8 && clean.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=') {
        if let Some(bytes) = base32_decode(&clean) {
            if printable_ratio(&bytes) >= 0.85 {
                return Some(("base32", String::from_utf8_lossy(&bytes).to_string()));
            }
        }
    }
    if clean.len() >= 8 {
        if let Some(bytes) = base64_decode(&clean) {
            if printable_ratio(&bytes) >= 0.85 {
                return Some(("base64", String::from_utf8_lossy(&bytes).to_string()));
            }
        }
    }
    None
}

pub fn analyze_covert_channels(net: &NetworkAnalysis) -> CovertReport {
    let mut dns_records = Vec::new();
    let mut dns_groups: BTreeMap<String, Vec<(Option<u64>, String)>> = BTreeMap::new();
    let mut dns_seen: BTreeSet<String> = BTreeSet::new();

    let mut icmp_payloads: Vec<Vec<u8>> = Vec::new();
    let mut icmp_lengths: Vec<usize> = Vec::new();
    let mut icmp_ttls: Vec<u8> = Vec::new();
    let mut icmp_seqs: Vec<u16> = Vec::new();
    let mut icmp_seen_seq: BTreeSet<(u16, u16)> = BTreeSet::new();

    let mut ip_ttls_by_pair: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
    let mut syn_ports_by_pair: BTreeMap<(String, String), Vec<u16>> = BTreeMap::new();
    let mut packet_times_by_pair: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();

    for pkt in &net.packets {
        let pair = (pkt.src_ip.clone(), pkt.dst_ip.clone());
        if pkt.ttl > 0 {
            let v = ip_ttls_by_pair.entry(pair.clone()).or_default();
            if v.len() < 1024 { v.push(pkt.ttl); }
        }
        let tv = packet_times_by_pair.entry(pair.clone()).or_default();
        if tv.len() < 1024 { tv.push(pkt.ts_ns); }

        match &pkt.l4 {
            L4Info::Udp { src_port, dst_port, .. } if *src_port == 53 || *dst_port == 53 => {
                if let Some(rec) = parse_dns(&pkt.payload, pkt.index) {
                    if !rec.is_response {
                        let key = rec.qname.to_ascii_lowercase();
                        if dns_seen.insert(key) {
                            if let Some((base, subs)) = base_domain_of(&rec.qname) {
                                if !subs.is_empty() {
                                    // Support optional numeric sequence prefix like `001.<payload>.exfil.com`
                                    let (seq, chunk) = if subs.len() >= 2 && subs[0].bytes().all(|b| b.is_ascii_digit()) {
                                        (subs[0].parse::<u64>().ok(), subs[1..].join(""))
                                    } else {
                                        (None, subs.join(""))
                                    };
                                    dns_groups.entry(base).or_default().push((seq, chunk));
                                }
                            }
                        }
                    }
                    dns_records.push(rec);
                }
            }
            L4Info::Tcp { dst_port, flags, .. } => {
                if (*flags & TCP_SYN) != 0 && (*flags & 0x10) == 0 {
                    let pv = syn_ports_by_pair.entry(pair).or_default();
                    if pv.len() < 64 && !pv.contains(dst_port) {
                        pv.push(*dst_port);
                    }
                }
            }
            L4Info::Icmp { icmp_type, ident, seq, .. } => {
                // Prefer echo requests (8) to avoid duplicating echo replies (0)
                if *icmp_type == 8 || (*icmp_type == 0 && !icmp_seen_seq.contains(&(*ident, *seq))) {
                    if *icmp_type == 8 { icmp_seen_seq.insert((*ident, *seq)); }
                    if !pkt.payload.is_empty() && !is_standard_icmp_payload(&pkt.payload) {
                        icmp_payloads.push(pkt.payload.clone());
                        icmp_lengths.push(pkt.payload.len());
                    }
                    icmp_ttls.push(pkt.ttl);
                    icmp_seqs.push(*seq);
                }
            }
            _ => {}
        }
    }

    // DNS exfil reassembly
    let mut dns_exfil = Vec::new();
    for (base, mut entries) in dns_groups {
        if entries.len() < 2 {
            continue;
        }
        let all_seq = entries.iter().all(|(s, _)| s.is_some());
        if all_seq {
            entries.sort_by_key(|(s, _)| s.unwrap_or(0));
        }
        let concat: String = entries.iter().map(|(_, c)| c.as_str()).collect();
        if let Some((enc, decoded)) = try_decode_concat(&concat) {
            dns_exfil.push(DnsExfilResult {
                base_domain: base,
                unique_labels: entries.len(),
                concatenated: concat,
                encoding: enc.to_string(),
                decoded,
            });
        }
    }

    // ICMP covert summary
    let icmp = if !icmp_payloads.is_empty() || icmp_ttls.len() >= 16 {
        let mut concat_bytes = Vec::new();
        for p in &icmp_payloads {
            // If payload is a single byte or short chunk, append all.
            if p.len() <= 64 {
                concat_bytes.extend_from_slice(p);
            } else {
                concat_bytes.extend_from_slice(&p[..64]);
            }
        }
        let unique_payload_text = String::from_utf8_lossy(&concat_bytes).to_string();
        let len_ascii_bytes: Vec<u8> = icmp_lengths.iter().filter_map(|&l| {
            if (0x20..=0x7e).contains(&(l as u8)) { Some(l as u8) } else { None }
        }).collect();
        let length_as_ascii = if len_ascii_bytes.len() >= 4 && len_ascii_bytes.len() == icmp_lengths.len() {
            Some(String::from_utf8_lossy(&len_ascii_bytes).to_string())
        } else {
            None
        };
        let ttl_decoded = decode_2bit_ttl(&icmp_ttls);
        Some(IcmpCovertResult {
            packet_count: icmp_payloads.len().max(icmp_ttls.len()),
            unique_payload_text,
            length_as_ascii,
            ttl_sequence: icmp_ttls,
            seq_sequence: icmp_seqs,
            ttl_decoded,
        })
    } else {
        None
    };

    // Header & Timing covert channels
    let mut header_and_timing = Vec::new();
    for ((src, dst), ttls) in &ip_ttls_by_pair {
        if let Some(decoded) = decode_2bit_ttl(ttls) {
            header_and_timing.push(HeaderCovertResult {
                kind: "ttl_2bit".to_string(),
                flow_anchor: format!("{}->{}", src, dst),
                sample_count: ttls.len(),
                decoded,
                detail: "2-bit covert channel encoded in IPv4 TTL {63/64,127/128,191/192,255}".to_string(),
            });
        }
    }
    for ((src, dst), ports) in &syn_ports_by_pair {
        if ports.len() >= 3 && ports.len() <= 16 {
            let pstr: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
            header_and_timing.push(HeaderCovertResult {
                kind: "port_knocking".to_string(),
                flow_anchor: format!("{}->{}", src, dst),
                sample_count: ports.len(),
                decoded: pstr.join(","),
                detail: format!("{} distinct SYN dst ports observed", ports.len()),
            });
        }
    }
    for ((src, dst), times) in &packet_times_by_pair {
        if times.len() >= 17 {
            let deltas_ms: Vec<u64> = times.windows(2).map(|w| w[1].saturating_sub(w[0]) / 1_000_000).collect();
            if let Some((decoded, detail)) = try_decode_timing_bits(&deltas_ms) {
                header_and_timing.push(HeaderCovertResult {
                    kind: "timing_binary".to_string(),
                    flow_anchor: format!("{}->{}", src, dst),
                    sample_count: deltas_ms.len(),
                    decoded,
                    detail,
                });
            }
        }
    }

    CovertReport {
        dns_records,
        dns_exfil,
        icmp,
        header_and_timing,
    }
}
