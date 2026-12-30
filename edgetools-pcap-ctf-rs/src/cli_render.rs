//! Crisp, high-signal CTFer terminal output renderer (supports --no-color).

use crate::engine::{clip_bytes, clip_preview, CtfAnalysis};
use crate::pcap::link_type_name;
use crate::request::{ActionRequest, DecodeKind, HuntKind};

struct Palette {
    color: bool,
}

impl Palette {
    fn c(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{}m{}\x1b[0m", code, text)
        } else {
            text.to_string()
        }
    }
    fn bold(&self, s: &str) -> String { self.c("1", s) }
    fn green(&self, s: &str) -> String { self.c("1;32", s) }
    fn yellow(&self, s: &str) -> String { self.c("1;33", s) }
    fn cyan(&self, s: &str) -> String { self.c("1;36", s) }
    fn magenta(&self, s: &str) -> String { self.c("1;35", s) }
    fn dim(&self, s: &str) -> String { self.c("2", s) }
}

pub fn render_triage(a: &CtfAnalysis, color: bool) -> String {
    let p = Palette { color };
    let mut out = String::new();
    let lts: Vec<&str> = a.capture.link_types.iter().map(|&l| link_type_name(l)).collect();
    out.push_str(&format!(
        "{} {} ({}, {} bytes, {} pkts, {} streams, link={})\n",
        p.cyan("== PCAP CTF TRIAGE =="),
        p.bold(&a.file_name),
        a.capture.format.as_str(),
        a.file_size,
        a.capture.packets.len(),
        a.net.streams.len(),
        lts.join(",")
    ));

    if !a.ctf.flags.is_empty() {
        out.push_str(&format!("\n{}\n", p.green("[FLAG HITS]")));
        for f in a.ctf.flags.iter().take(12) {
            let chain = if f.decode_chain.is_empty() {
                String::new()
            } else {
                format!(" [{}]", f.decode_chain.join(" -> "))
            };
            out.push_str(&format!("  * {}  ({} @ {}){}\n", p.green(&f.value), f.source, f.anchor, chain));
        }
    }

    out.push_str(&format!("\n{}\n", p.yellow("[HIGH-SIGNAL ALERTS]")));
    let mut any_alert = false;
    let mut next = Vec::new();
    if !a.usb.keyboards.is_empty() {
        any_alert = true;
        out.push_str(&format!("  [USB-KBD] {} device(s) -> {}\n", a.usb.keyboards.len(), clip_preview(&a.usb.keyboards[0].replayed_text, 90)));
        next.push(format!("edgetools-pcap-ctf-rs usb {}", a.file_name));
    }
    if !a.usb.mice.is_empty() {
        any_alert = true;
        out.push_str(&format!("  [USB-MOUSE] {} device(s) -> {} pts ({} clicks)\n", a.usb.mice.len(), a.usb.mice[0].points.len(), a.usb.mice[0].click_points));
        next.push(format!("edgetools-pcap-ctf-rs mouse {} -o out", a.file_name));
    }
    for s in &a.ctf.sqli {
        any_alert = true;
        out.push_str(&format!("  [BLIND-SQLI:{}] {} -> {}\n", s.mode.to_uppercase(), s.endpoint, p.green(&s.reconstructed)));
        next.push(format!("edgetools-pcap-ctf-rs sqli {}", a.file_name));
    }
    for w in a.ctf.webshells.iter().take(4) {
        any_alert = true;
        let k = w.key_used.as_deref().unwrap_or("-");
        out.push_str(&format!("  [WEBSHELL:{}] {}#{} key={} -> {}\n", w.family.to_uppercase(), w.stream_id, w.txn_id, k, clip_preview(&w.res_decoded, 80)));
    }
    if !a.ctf.webshells.is_empty() {
        next.push(format!("edgetools-pcap-ctf-rs webshell {}", a.file_name));
    }
    for d in &a.covert.dns_exfil {
        any_alert = true;
        out.push_str(&format!("  [DNS-EXFIL] {} ({}) -> {}\n", d.base_domain, d.encoding, clip_preview(&d.decoded, 90)));
    }
    if !a.covert.dns_exfil.is_empty() {
        next.push(format!("edgetools-pcap-ctf-rs dns {}", a.file_name));
    }
    if let Some(ref ic) = a.covert.icmp {
        any_alert = true;
        out.push_str(&format!("  [ICMP-COVERT] {} pkts | payload={}\n", ic.packet_count, clip_preview(&ic.unique_payload_text, 70)));
        if let Some(ref la) = ic.length_as_ascii {
            out.push_str(&format!("                len->ascii={}\n", la));
        }
        next.push(format!("edgetools-pcap-ctf-rs icmp {}", a.file_name));
    }
    for h in &a.covert.header_and_timing {
        any_alert = true;
        out.push_str(&format!("  [COVERT:{}] {} -> {}\n", h.kind, h.flow_anchor, clip_preview(&h.decoded, 80)));
    }
    if !a.http.range_files.is_empty() {
        any_alert = true;
        for rf in &a.http.range_files {
            out.push_str(&format!("  [HTTP-206] {} ({} slices, {:.1}% covered, {}B)\n", rf.key, rf.slice_count, rf.coverage_pct, rf.total_size));
        }
    }
    if !a.ctf.creds.is_empty() {
        any_alert = true;
        out.push_str(&format!("  [CREDS] {} hit(s): e.g. {} {}:{} \n", a.ctf.creds.len(), a.ctf.creds[0].protocol, a.ctf.creds[0].username, a.ctf.creds[0].secret));
        next.push(format!("edgetools-pcap-ctf-rs creds {}", a.file_name));
    }
    if !a.carved.is_empty() {
        any_alert = true;
        let names: Vec<&str> = a.carved.iter().take(5).map(|c| c.suggested_name.as_str()).collect();
        out.push_str(&format!("  [CARVABLE] {} file(s): {}\n", a.carved.len(), names.join(", ")));
        next.push(format!("edgetools-pcap-ctf-rs carve {} -o out", a.file_name));
    }
    if !a.ctf.transcripts.is_empty() {
        any_alert = true;
        let ps: Vec<&str> = a.ctf.transcripts.iter().map(|t| t.protocol.as_str()).collect();
        out.push_str(&format!("  [PLAINTEXT] {}\n", ps.join(", ")));
        next.push(format!("edgetools-pcap-ctf-rs ftp {}", a.file_name));
    }
    if !any_alert {
        out.push_str(&format!("  {}\n", p.dim("(no automatic CTF anomalies triggered)")));
    }

    if !a.net.streams.is_empty() {
        out.push_str(&format!("\n{}\n", p.magenta("[TOP STREAMS]")));
        let mut s = a.net.streams.iter().collect::<Vec<_>>();
        s.sort_by(|x, y| y.total_bytes.cmp(&x.total_bytes).then_with(|| x.id.cmp(&y.id)));
        for st in s.into_iter().take(6) {
            out.push_str(&format!(
                "  {:<7} {:>15}:{:<5} <-> {:>15}:{:<5}  {:>6}B  {} pkts\n",
                st.id, st.client_ip, st.client_port, st.server_ip, st.server_port, st.total_bytes, st.packet_count
            ));
        }
    }

    if !next.is_empty() {
        out.push_str(&format!("\n{}\n", p.cyan("[NEXT COMMANDS]")));
        next.sort();
        next.dedup();
        for cmd in next.iter().take(6) {
            out.push_str(&format!("  $ {}\n", cmd));
        }
    }
    out
}

pub fn render_hunt(a: &CtfAnalysis, req: &ActionRequest, color: bool) -> String {
    let p = Palette { color };
    let mut out = String::new();
    let want = |k: HuntKind| req.hunt_kind == HuntKind::All || req.hunt_kind == k;

    if want(HuntKind::Flags) {
        out.push_str(&format!("{}\n", p.green(&format!("== FLAGS ({}) ==", a.ctf.flags.len()))));
        for f in &a.ctf.flags {
            let c = if f.decode_chain.is_empty() { String::new() } else { format!(" [{}]", f.decode_chain.join("->")) };
            out.push_str(&format!("  {}  ({} @ {}){}\n", f.value, f.source, f.anchor, c));
        }
    }
    if want(HuntKind::Creds) && !a.ctf.creds.is_empty() {
        out.push_str(&format!("{}\n", p.yellow(&format!("== CREDS ({}) ==", a.ctf.creds.len()))));
        for c in &a.ctf.creds {
            out.push_str(&format!("  [{} {}] {} -> {} : {}\n", c.protocol, c.stream_id, c.kind, c.username, c.secret));
        }
    }
    if want(HuntKind::Sqli) && !a.ctf.sqli.is_empty() {
        out.push_str(&format!("{}\n", p.cyan(&format!("== BLIND SQLI ({}) ==", a.ctf.sqli.len()))));
        for s in &a.ctf.sqli {
            out.push_str(&format!("  [{}] {} ({} reqs, {} chars): {}\n    {}\n", s.mode, s.endpoint, s.sample_count, s.positions_recovered, p.green(&s.reconstructed), p.dim(&s.detail)));
        }
    }
    if want(HuntKind::Webshell) && !a.ctf.webshells.is_empty() {
        out.push_str(&format!("{}\n", p.magenta(&format!("== WEBSHELLS ({}) ==", a.ctf.webshells.len()))));
        for w in &a.ctf.webshells {
            out.push_str(&format!(
                "  [{}] {}#{} {} (key={})\n    REQ: {}\n    RES: {}\n",
                w.family.to_uppercase(),
                w.stream_id,
                w.txn_id,
                w.path,
                w.key_used.as_deref().unwrap_or("-"),
                clip_preview(&w.req_decoded, 240),
                clip_preview(&w.res_decoded, 240)
            ));
        }
    }
    if want(HuntKind::DnsExfil) && !a.covert.dns_exfil.is_empty() {
        out.push_str(&format!("{}\n", p.cyan("== DNS EXFIL ==")));
        for d in &a.covert.dns_exfil {
            out.push_str(&format!("  {} ({} labels, {}): {}\n", d.base_domain, d.unique_labels, d.encoding, d.decoded));
        }
    }
    if want(HuntKind::IcmpCovert) {
        if let Some(ref ic) = a.covert.icmp {
            out.push_str(&format!("{}\n", p.cyan("== ICMP COVERT ==")));
            out.push_str(&format!("  pkts={} payload={}\n", ic.packet_count, ic.unique_payload_text));
            if let Some(ref la) = ic.length_as_ascii {
                out.push_str(&format!("  length->ascii: {}\n", la));
            }
            if let Some(ref td) = ic.ttl_decoded {
                out.push_str(&format!("  ttl_2bit: {}\n", td));
            }
        }
    }
    if (want(HuntKind::HeaderCovert) || want(HuntKind::Timing)) && !a.covert.header_and_timing.is_empty() {
        out.push_str(&format!("{}\n", p.yellow("== HEADER & TIMING COVERT ==")));
        for h in &a.covert.header_and_timing {
            out.push_str(&format!("  [{}] {} ({} samples) -> {} ({})\n", h.kind, h.flow_anchor, h.sample_count, h.decoded, h.detail));
        }
    }
    if want(HuntKind::Uploads) && !a.http.uploads.is_empty() {
        out.push_str(&format!("{}\n", p.yellow(&format!("== HTTP UPLOADS ({}) ==", a.http.uploads.len()))));
        for u in &a.http.uploads {
            out.push_str(&format!("  {} ({}B, {}) sha256={}\n", u.filename, u.data.len(), u.content_type, &u.sha256[..16]));
        }
    }
    if out.is_empty() {
        out.push_str(&format!("{}\n", p.dim("(no hits for requested hunt kind)")));
    }
    out
}

pub fn render_decode(a: &CtfAnalysis, req: &ActionRequest, saved: &[String], color: bool) -> String {
    let p = Palette { color };
    let mut out = String::new();
    match req.decode_kind {
        DecodeKind::UsbKeyboard => {
            out.push_str(&format!("{}\n", p.cyan(&format!("== USB KEYBOARD ({}) ==", a.usb.link_format))));
            if a.usb.keyboards.is_empty() { out.push_str("  (no keyboard HID reports found)\n"); }
            for kb in &a.usb.keyboards {
                out.push_str(&format!("  [{}] {} reports, {} key events\n  REPLAYED: {}\n  RAW     : {}\n", kb.endpoint, kb.report_count, kb.key_event_count, p.green(&kb.replayed_text), p.dim(&kb.raw_typed_text)));
            }
        }
        DecodeKind::UsbMouse => {
            out.push_str(&format!("{}\n", p.cyan(&format!("== USB MOUSE ({}) ==", a.usb.link_format))));
            if a.usb.mice.is_empty() { out.push_str("  (no mouse HID reports found)\n"); }
            for m in &a.usb.mice {
                out.push_str(&format!("  [{}] {} reports, {} click pts, bbox=({},{} -> {},{})\n", m.endpoint, m.report_count, m.click_points, m.bbox.0, m.bbox.1, m.bbox.2, m.bbox.3));
            }
            if !saved.is_empty() {
                out.push_str(&format!("  SAVED: {}\n", saved.join(", ")));
            } else if !a.usb.mice.is_empty() {
                out.push_str(&format!("  TIP: add `-o out` to export SVG & CSV!\n"));
            }
        }
        DecodeKind::Http => {
            out.push_str(&format!("{}\n", p.cyan(&format!("== HTTP ({} txns, {} range206) ==", a.http.txns.len(), a.http.range_files.len()))));
            for t in a.http.txns.iter().take(20) {
                out.push_str(&format!("  {}#{} {} {} -> {} ({}ms, {}B, gz={})\n", t.stream_id, t.txn_id, t.method, t.path, t.status, t.latency_ms, t.res_body.len(), t.res_decompressed));
            }
            for rf in &a.http.range_files {
                out.push_str(&format!("  [206] {} ({} slices, {:.1}%, {}B): {}\n", rf.key, rf.slice_count, rf.coverage_pct, rf.total_size, clip_bytes(&rf.data, 80)));
            }
        }
        DecodeKind::Dns => {
            out.push_str(&format!("{}\n", p.cyan(&format!("== DNS EXFIL ({} groups) ==", a.covert.dns_exfil.len()))));
            for d in &a.covert.dns_exfil {
                out.push_str(&format!("  {} ({}, {} labels): {}\n", d.base_domain, d.encoding, d.unique_labels, p.green(&d.decoded)));
            }
        }
        DecodeKind::Icmp => {
            out.push_str(&format!("{}\n", p.cyan("== ICMP COVERT ==")));
            if let Some(ref ic) = a.covert.icmp {
                out.push_str(&format!("  pkts={}\n  payload: {}\n", ic.packet_count, ic.unique_payload_text));
                if let Some(ref la) = ic.length_as_ascii { out.push_str(&format!("  len->ascii: {}\n", la)); }
                if let Some(ref td) = ic.ttl_decoded { out.push_str(&format!("  ttl_2bit: {}\n", td)); }
            } else {
                out.push_str("  (no ICMP covert data found)\n");
            }
        }
        DecodeKind::FtpSmtp => {
            out.push_str(&format!("{}\n", p.cyan("== FTP / SMTP / TELNET / IRC ==")));
            for f in &a.ctf.proto_files {
                out.push_str(&format!("  [FILE:{}] {} ({}B) preview={}\n", f.source.to_uppercase(), f.filename, f.data.len(), clip_bytes(&f.data, 80)));
            }
            for t in &a.ctf.transcripts {
                out.push_str(&format!("  [{} {}] {}\n    {}\n", t.protocol.to_uppercase(), t.stream_id, t.summary, clip_preview(&t.text, 240)));
            }
        }
        DecodeKind::PayloadChain => {
            out.push_str(&format!("{}\n", p.cyan(&format!("== AUTO DECODE CHAINS ({}) ==", a.ctf.decode_chains.len()))));
            for d in a.ctf.decode_chains.iter().take(20) {
                let tag = if d.flag_hit { p.green(" [FLAG]") } else { String::new() };
                out.push_str(&format!("  [{}]{} {} @ {} -> {}\n", d.chain.join("->"), tag, d.source, d.anchor, clip_preview(&d.decoded, 160)));
            }
        }
    }
    out
}

pub fn render_stream(a: &CtfAnalysis, stream_id: Option<&str>, color: bool) -> String {
    let p = Palette { color };
    let st = stream_id
        .and_then(|id| a.net.streams.iter().find(|s| s.id == id))
        .or_else(|| a.net.streams.first());
    let Some(st) = st else { return "(no streams)\n".to_string(); };
    format!(
        "{} {} ({}:{} <-> {}:{})\n{}\n{}\n{}\n{}\n",
        p.cyan("== STREAM =="),
        st.id,
        st.client_ip,
        st.client_port,
        st.server_ip,
        st.server_port,
        p.yellow(&format!("--- C2S ({}B) ---", st.c2s.len())),
        clip_bytes(&st.c2s, 2000),
        p.green(&format!("--- S2C ({}B) ---", st.s2c.len())),
        clip_bytes(&st.s2c, 2000)
    )
}

pub fn render_carve(a: &CtfAnalysis, saved: &[String], color: bool) -> String {
    let p = Palette { color };
    let mut out = format!("{}\n", p.cyan(&format!("== CARVED OBJECTS ({}) ==", a.carved.len())));
    for o in &a.carved {
        out.push_str(&format!("  {} {:<24} {:<7} {:>7}B  {}\n", o.id, o.suggested_name, o.format, o.data.len(), &o.sha256[..16]));
    }
    if !saved.is_empty() {
        out.push_str(&format!("  {} {}\n", p.green("SAVED:"), saved.join(", ")));
    }
    out
}
