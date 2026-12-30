//! USB HID Forensic Decoder (Windows USBPcap 249 & Linux USBMon 189/220):
//! - Keyboard replay with Shift, CapsLock, Backspace, Delete, Left/Right arrows + rawTypedText
//! - Mouse trajectory reconstruction (Left/Right/Middle/Move polylines) + SVG & CSV generators.

use std::collections::BTreeMap;

use crate::pcap::RawPacket;

#[derive(Debug, Clone)]
pub struct KeyboardResult {
    pub endpoint: String,
    pub report_count: usize,
    pub key_event_count: usize,
    pub replayed_text: String,
    pub raw_typed_text: String,
}

#[derive(Debug, Clone)]
pub struct MousePoint {
    pub x: i32,
    pub y: i32,
    pub button: u8,
    pub packet_index: usize,
}

#[derive(Debug, Clone)]
pub struct MouseResult {
    pub endpoint: String,
    pub report_count: usize,
    pub click_points: usize,
    pub bbox: (i32, i32, i32, i32), // (min_x, min_y, max_x, max_y)
    pub points: Vec<MousePoint>,
}

#[derive(Debug, Clone)]
pub struct UsbAnalysis {
    pub link_format: String,
    pub keyboards: Vec<KeyboardResult>,
    pub mice: Vec<MouseResult>,
}

fn hid_keycode_to_char(code: u8, shift: bool, caps: bool) -> Option<char> {
    let alpha_upper = shift ^ caps;
    let c = match code {
        0x04..=0x1d => {
            let base = b'a' + (code - 0x04);
            if alpha_upper { base.to_ascii_uppercase() } else { base }
        }
        0x1e => if shift { b'!' } else { b'1' },
        0x1f => if shift { b'@' } else { b'2' },
        0x20 => if shift { b'#' } else { b'3' },
        0x21 => if shift { b'$' } else { b'4' },
        0x22 => if shift { b'%' } else { b'5' },
        0x23 => if shift { b'^' } else { b'6' },
        0x24 => if shift { b'&' } else { b'7' },
        0x25 => if shift { b'*' } else { b'8' },
        0x26 => if shift { b'(' } else { b'9' },
        0x27 => if shift { b')' } else { b'0' },
        0x28 => b'\n',
        0x2b => b'\t',
        0x2c => b' ',
        0x2d => if shift { b'_' } else { b'-' },
        0x2e => if shift { b'+' } else { b'=' },
        0x2f => if shift { b'{' } else { b'[' },
        0x30 => if shift { b'}' } else { b']' },
        0x31 => if shift { b'|' } else { b'\\' },
        0x33 => if shift { b':' } else { b';' },
        0x34 => if shift { b'"' } else { b'\'' },
        0x35 => if shift { b'~' } else { b'`' },
        0x36 => if shift { b'<' } else { b',' },
        0x37 => if shift { b'>' } else { b'.' },
        0x38 => if shift { b'?' } else { b'/' },
        // Numpad
        0x54 => b'/',
        0x55 => b'*',
        0x56 => b'-',
        0x57 => b'+',
        0x58 => b'\n',
        0x59 => b'1',
        0x5a => b'2',
        0x5b => b'3',
        0x5c => b'4',
        0x5d => b'5',
        0x5e => b'6',
        0x5f => b'7',
        0x60 => b'8',
        0x61 => b'9',
        0x62 => b'0',
        0x63 => b'.',
        _ => return None,
    };
    Some(c as char)
}

/// Extracts `(endpoint_key, payload)` from USBPcap (249) or Linux USBMon (189 / 220).
fn extract_usb_hid_payload(pkt: &RawPacket) -> Option<(String, Vec<u8>)> {
    let d = &pkt.data;
    match pkt.link_type {
        249 => {
            // Windows USBPcap: headerLen u16 LE at [0..2], endpoint u8 at [21], transfer u8 at [22]
            if d.len() < 27 { return None; }
            let hlen = u16::from_le_bytes([d[0], d[1]]) as usize;
            if hlen < 27 || hlen >= d.len() { return None; }
            let endpoint = d[21];
            let transfer = d[22];
            if transfer != 0x01 { return None; } // Interrupt transfer only
            let data_len = u32::from_le_bytes([d[23], d[24], d[25], d[26]]) as usize;
            let payload = &d[hlen..];
            let take = if data_len > 0 && data_len <= payload.len() { data_len } else { payload.len() };
            if take == 0 { return None; }
            Some((format!("usbpcap:ep0x{:02x}", endpoint), payload[..take].to_vec()))
        }
        220 => {
            // Linux USBMon mmapped 64-byte header
            if d.len() < 64 { return None; }
            let xfer_type = d[9]; // 1 = interrupt
            let epnum = d[10];
            let event_type = d[8]; // 'C' = complete, 'S' = submit
            let data_len = u32::from_le_bytes([d[32], d[33], d[34], d[35]]) as usize;
            if xfer_type != 1 || (event_type != b'C' && event_type != b'S') { return None; }
            let avail = &d[64..];
            if avail.is_empty() { return None; }
            let take = if data_len > 0 && data_len <= avail.len() { data_len } else { avail.len() };
            Some((format!("usbmon64:ep0x{:02x}", epnum), avail[..take].to_vec()))
        }
        189 => {
            // Linux USBMon 48-byte header
            if d.len() < 48 { return None; }
            let xfer_type = d[9];
            let epnum = d[10];
            let data_len = u32::from_le_bytes([d[32], d[33], d[34], d[35]]) as usize;
            if xfer_type != 1 { return None; }
            let avail = &d[48..];
            if avail.is_empty() { return None; }
            let take = if data_len > 0 && data_len <= avail.len() { data_len } else { avail.len() };
            Some((format!("usbmon48:ep0x{:02x}", epnum), avail[..take].to_vec()))
        }
        _ => None,
    }
}

fn classify_reports(reports: &[(usize, Vec<u8>)]) -> &'static str {
    let n = reports.len();
    if n == 0 { return "unknown"; }
    let len8 = reports.iter().filter(|(_, r)| r.len() == 8).count();
    let len4 = reports.iter().filter(|(_, r)| r.len() == 4 || r.len() == 6).count();
    if len4 * 2 >= n {
        return "mouse";
    }
    if len8 * 2 >= n {
        // Keyboard boot reports have reserved byte [1] == 0 and keycodes in [2..8] mostly 0 or <= 0x73.
        let kbd_like = reports
            .iter()
            .filter(|(_, r)| r.len() == 8 && r[1] == 0 && r[2..].iter().all(|&k| k <= 0x73))
            .count();
        let all_zero_mod = reports.iter().filter(|(_, r)| r.len() == 8 && r[0] == 0 && r[1] == 0 && r[2..].iter().any(|&k| (0x04..=0x38).contains(&k))).count();
        if kbd_like * 10 >= len8 * 8 && (all_zero_mod > 0 || reports.iter().any(|(_, r)| r[0] == 0x02 || r[0] == 0x20)) {
            return "keyboard";
        }
        return "mouse";
    }
    "unknown"
}

fn replay_keyboard(endpoint: &str, reports: &[(usize, Vec<u8>)]) -> KeyboardResult {
    let mut replayed: Vec<char> = Vec::new();
    let mut cursor = 0usize;
    let mut raw = String::new();
    let mut prev_keys = [0u8; 6];
    let mut caps = false;
    let mut key_events = 0usize;

    for (_, r) in reports {
        if r.len() < 8 { continue; }
        let mod_byte = r[0];
        let shift = (mod_byte & 0x22) != 0;
        let keys = [r[2], r[3], r[4], r[5], r[6], r[7]];

        for &k in &keys {
            if k == 0 || prev_keys.contains(&k) {
                continue;
            }
            key_events += 1;
            match k {
                0x39 => {
                    caps = !caps;
                    raw.push_str("<CAPS>");
                }
                0x2a => {
                    raw.push_str("<BS>");
                    if cursor > 0 {
                        cursor -= 1;
                        replayed.remove(cursor);
                    }
                }
                0x4c => {
                    raw.push_str("<DEL>");
                    if cursor < replayed.len() {
                        replayed.remove(cursor);
                    }
                }
                0x50 => {
                    raw.push_str("<LEFT>");
                    cursor = cursor.saturating_sub(1);
                }
                0x4f => {
                    raw.push_str("<RIGHT>");
                    if cursor < replayed.len() { cursor += 1; }
                }
                _ => {
                    if let Some(ch) = hid_keycode_to_char(k, shift, caps) {
                        replayed.insert(cursor, ch);
                        cursor += 1;
                        raw.push(ch);
                    }
                }
            }
        }
        prev_keys = keys;
    }

    KeyboardResult {
        endpoint: endpoint.to_string(),
        report_count: reports.len(),
        key_event_count: key_events,
        replayed_text: replayed.into_iter().collect(),
        raw_typed_text: raw,
    }
}

fn decode_mouse(endpoint: &str, reports: &[(usize, Vec<u8>)]) -> MouseResult {
    let mut x = 0i32;
    let mut y = 0i32;
    let mut min_x = 0i32;
    let mut max_x = 0i32;
    let mut min_y = 0i32;
    let mut max_y = 0i32;
    let mut points = Vec::with_capacity(reports.len());
    let mut clicks = 0usize;

    for (pkt_idx, r) in reports {
        if r.len() < 3 { continue; }
        let (btn, dx, dy) = if r.len() == 6 || (r.len() >= 8 && r[1] != 0 && r[2] == 0) {
            (r[0], i16::from_le_bytes([r[1], r[2]]) as i32, i16::from_le_bytes([r[3], r[4]]) as i32)
        } else {
            (r[0], (r[1] as i8) as i32, (r[2] as i8) as i32)
        };
        x = x.saturating_add(dx);
        y = y.saturating_add(dy);
        if x < min_x { min_x = x; }
        if x > max_x { max_x = x; }
        if y < min_y { min_y = y; }
        if y > max_y { max_y = y; }
        if btn != 0 { clicks += 1; }
        points.push(MousePoint { x, y, button: btn, packet_index: *pkt_idx });
    }

    MouseResult {
        endpoint: endpoint.to_string(),
        report_count: reports.len(),
        click_points: clicks,
        bbox: (min_x, min_y, max_x, max_y),
        points,
    }
}

pub fn render_mouse_svg(m: &MouseResult, invert_y: bool) -> String {
    let pad = 20i32;
    let (min_x, min_y, max_x, max_y) = m.bbox;
    let map_y = |py: i32| if invert_y { max_y + min_y - py } else { py };
    let vx = min_x - pad;
    let vy = min_y - pad;
    let vw = (max_x - min_x).max(1) + pad * 2;
    let vh = (max_y - min_y).max(1) + pad * 2;

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{} {} {} {}\" width=\"1200\" height=\"600\">\n\
         <rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" fill=\"#ffffff\"/>\n",
        vx, vy, vw, vh, vx, vy, vw, vh
    );

    let mut emit_segment = |pts: &[(i32, i32)], btn: u8| {
        if pts.len() < 2 {
            return;
        }
        let (color, width, opacity) = if (btn & 0x01) != 0 {
            ("#111827", 3.0, "1")
        } else if (btn & 0x02) != 0 {
            ("#dc2626", 2.5, "1")
        } else if (btn & 0x04) != 0 {
            ("#2563eb", 2.5, "1")
        } else {
            ("#d1d5db", 0.8, "0.45")
        };
        svg.push_str(&format!(
            "<polyline fill=\"none\" stroke=\"{}\" stroke-width=\"{}\" stroke-linecap=\"round\" stroke-linejoin=\"round\" opacity=\"{}\" points=\"",
            color, width, opacity
        ));
        for (i, (px, py)) in pts.iter().enumerate() {
            if i > 0 { svg.push(' '); }
            svg.push_str(&format!("{},{}", px, py));
        }
        svg.push_str("\"/>\n");
    };

    let mut cur_btn = 0u8;
    let mut seg: Vec<(i32, i32)> = Vec::new();
    for pt in &m.points {
        let p = (pt.x, map_y(pt.y));
        if seg.is_empty() {
            cur_btn = pt.button;
            seg.push(p);
        } else if pt.button == cur_btn {
            seg.push(p);
        } else {
            if pt.button != 0 && cur_btn == 0 {
                emit_segment(&seg, cur_btn);
                seg.clear();
                cur_btn = pt.button;
                seg.push(p);
            } else {
                seg.push(p);
                emit_segment(&seg, cur_btn);
                seg.clear();
                cur_btn = pt.button;
                seg.push(p);
            }
        }
    }
    emit_segment(&seg, cur_btn);
    svg.push_str("</svg>\n");
    svg
}

pub fn render_mouse_csv(m: &MouseResult) -> String {
    let mut out = String::from("x,y,button,packetIndex\n");
    for pt in &m.points {
        out.push_str(&format!("{},{},{},{}\n", pt.x, pt.y, pt.button, pt.packet_index));
    }
    out
}

pub fn analyze_usb(raw_packets: &[RawPacket]) -> UsbAnalysis {
    let mut link_format = "none".to_string();
    let mut by_ep: BTreeMap<String, Vec<(usize, Vec<u8>)>> = BTreeMap::new();

    for pkt in raw_packets {
        if matches!(pkt.link_type, 189 | 220 | 249) {
            if link_format == "none" {
                link_format = match pkt.link_type {
                    249 => "usbpcap",
                    220 => "usbmon64",
                    189 => "usbmon48",
                    _ => "usb",
                }.to_string();
            }
            if let Some((ep, payload)) = extract_usb_hid_payload(pkt) {
                by_ep.entry(ep).or_default().push((pkt.index, payload));
            }
        }
    }

    let mut keyboards = Vec::new();
    let mut mice = Vec::new();
    for (ep, reports) in by_ep {
        match classify_reports(&reports) {
            "keyboard" => keyboards.push(replay_keyboard(&ep, &reports)),
            "mouse" => mice.push(decode_mouse(&ep, &reports)),
            _ => {}
        }
    }

    UsbAnalysis {
        link_format,
        keyboards,
        mice,
    }
}
