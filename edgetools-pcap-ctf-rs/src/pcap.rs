//! Tolerant pure-Rust parser for Classic PCAP (LE/BE, us/ns) and PCAPNG (SHB/IDB/EPB/SPB/OPB).

use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureFormat {
    PcapLeUs,
    PcapBeUs,
    PcapLeNs,
    PcapBeNs,
    PcapNg,
}

impl CaptureFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureFormat::PcapLeUs => "pcap-le-us",
            CaptureFormat::PcapBeUs => "pcap-be-us",
            CaptureFormat::PcapLeNs => "pcap-le-ns",
            CaptureFormat::PcapBeNs => "pcap-be-ns",
            CaptureFormat::PcapNg => "pcapng",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawPacket {
    pub index: usize,
    pub ts_ns: u64,
    pub link_type: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedCapture {
    pub format: CaptureFormat,
    pub link_types: Vec<u32>,
    pub packets: Vec<RawPacket>,
    pub malformed_packets: usize,
    pub truncated_at_byte: Option<u64>,
    pub limit_hit: bool,
}

#[derive(Debug, Clone)]
pub struct CaptureError {
    pub code: &'static str,
    pub message: String,
}

pub fn link_type_name(lt: u32) -> &'static str {
    match lt {
        0 => "NULL",
        1 => "ETHERNET",
        101 => "RAW_IP",
        108 => "LOOP",
        113 => "LINUX_SLL",
        189 => "USB_LINUX",
        220 => "USB_LINUX_MMAPPED",
        228 => "RAW_IPV4",
        229 => "RAW_IPV6",
        249 => "USBPCAP",
        276 => "LINUX_SLL2",
        _ => "OTHER",
    }
}

pub fn parse_capture(data: &[u8], max_packets: usize) -> Result<ParsedCapture, CaptureError> {
    if data.len() < 4 {
        return Err(CaptureError {
            code: "UNSUPPORTED_FORMAT",
            message: "file too short to be a PCAP or PCAPNG capture".to_string(),
        });
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match magic {
        0xd4c3b2a1 => parse_pcap(data, CaptureFormat::PcapLeUs, true, false, max_packets),
        0xa1b2c3d4 => parse_pcap(data, CaptureFormat::PcapBeUs, false, false, max_packets),
        0x4d3cb2a1 => parse_pcap(data, CaptureFormat::PcapLeNs, true, true, max_packets),
        0xa1b23c4d => parse_pcap(data, CaptureFormat::PcapBeNs, false, true, max_packets),
        0x0a0d0d0a => parse_pcapng(data, max_packets),
        _ => Err(CaptureError {
            code: "UNSUPPORTED_FORMAT",
            message: format!(
                "unrecognized capture magic 0x{:08x} (expected PCAP or PCAPNG)",
                magic
            ),
        }),
    }
}

fn r16(buf: &[u8], off: usize, le: bool) -> u16 {
    let b = [buf[off], buf[off + 1]];
    if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
}

fn r32(buf: &[u8], off: usize, le: bool) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
}

fn parse_pcap(
    data: &[u8],
    format: CaptureFormat,
    le: bool,
    is_ns: bool,
    max_packets: usize,
) -> Result<ParsedCapture, CaptureError> {
    if data.len() < 24 {
        return Err(CaptureError {
            code: "PARSE_ERROR",
            message: "truncated PCAP global header (< 24 bytes)".to_string(),
        });
    }
    let snaplen = r32(data, 16, le);
    let link_type = r32(data, 20, le);
    let mut pos = 24usize;
    let mut packets = Vec::new();
    let mut malformed = 0usize;
    let mut truncated_at = None;
    let mut limit_hit = false;

    while pos < data.len() {
        if packets.len() >= max_packets {
            limit_hit = true;
            break;
        }
        if pos + 16 > data.len() {
            truncated_at = Some(pos as u64);
            break;
        }
        let ts_sec = r32(data, pos, le) as u64;
        let ts_sub = r32(data, pos + 4, le) as u64;
        let incl_len = r32(data, pos + 8, le) as usize;
        let orig_len = r32(data, pos + 12, le);
        pos += 16;

        let cap_guard = (snaplen as usize).max(65535).min(16 * 1024 * 1024);
        if incl_len > cap_guard {
            malformed += 1;
            truncated_at = Some((pos - 16) as u64);
            break;
        }
        if pos.saturating_add(incl_len) > data.len() {
            truncated_at = Some((pos - 16) as u64);
            break;
        }
        let ts_ns = if is_ns {
            ts_sec.saturating_mul(1_000_000_000).saturating_add(ts_sub)
        } else {
            ts_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_sub.saturating_mul(1_000))
        };
        packets.push(RawPacket {
            index: packets.len() + 1,
            ts_ns,
            link_type,
            orig_len,
            data: data[pos..pos + incl_len].to_vec(),
        });
        pos += incl_len;
    }

    if packets.is_empty() {
        return Err(CaptureError {
            code: "PARSE_ERROR",
            message: "no valid packets found in PCAP file".to_string(),
        });
    }

    Ok(ParsedCapture {
        format,
        link_types: vec![link_type],
        packets,
        malformed_packets: malformed,
        truncated_at_byte: truncated_at,
        limit_hit,
    })
}

#[derive(Debug, Clone, Copy)]
struct NgInterface {
    link_type: u32,
    ts_num: u64,
    ts_den: u64,
}

impl NgInterface {
    fn to_ns(self, raw_ts: u64) -> u64 {
        if self.ts_den == 1 {
            raw_ts.saturating_mul(self.ts_num)
        } else {
            ((raw_ts as u128).saturating_mul(1_000_000_000u128) / (self.ts_den as u128)) as u64
        }
    }
}

fn parse_tsresol_option(opt: &[u8]) -> (u64, u64) {
    if opt.is_empty() {
        return (1_000, 1);
    }
    let b = opt[0];
    if b & 0x80 == 0 {
        let exp = (b & 0x7f) as u32;
        if exp <= 9 {
            (10u64.pow(9 - exp), 1)
        } else {
            (1, 10u64.pow((exp - 9).min(9)))
        }
    } else {
        let exp = (b & 0x7f) as u32;
        (1, 1u64.checked_shl(exp).unwrap_or(1_000_000))
    }
}

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

fn parse_pcapng(data: &[u8], max_packets: usize) -> Result<ParsedCapture, CaptureError> {
    let mut pos = 0usize;
    let mut le = true;
    let mut interfaces: Vec<NgInterface> = Vec::new();
    let mut link_set: BTreeSet<u32> = BTreeSet::new();
    let mut packets = Vec::new();
    let mut malformed = 0usize;
    let mut truncated_at = None;
    let mut limit_hit = false;

    while pos < data.len() {
        if packets.len() >= max_packets {
            limit_hit = true;
            break;
        }
        if pos + 12 > data.len() {
            truncated_at = Some(pos as u64);
            break;
        }
        let block_type_be = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        if block_type_be == 0x0a0d0d0a {
            if pos + 28 > data.len() {
                truncated_at = Some(pos as u64);
                break;
            }
            let bom_le = u32::from_le_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]);
            let bom_be = u32::from_be_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]);
            if bom_le == 0x1a2b3c4d {
                le = true;
            } else if bom_be == 0x1a2b3c4d {
                le = false;
            } else {
                return Err(CaptureError {
                    code: "PARSE_ERROR",
                    message: "invalid PCAPNG byte-order magic in SHB".to_string(),
                });
            }
            interfaces.clear();
        }
        let block_type = r32(data, pos, le);
        let block_len = r32(data, pos + 4, le) as usize;
        if block_len < 12 || (block_len & 3) != 0 {
            malformed += 1;
            truncated_at = Some(pos as u64);
            break;
        }
        if pos.saturating_add(block_len) > data.len() {
            truncated_at = Some(pos as u64);
            break;
        }
        let body = &data[pos + 8..pos + block_len - 4];
        if r32(data, pos + block_len - 4, le) as usize != block_len {
            malformed += 1;
        }

        match block_type {
            0x0a0d0d0a => {}
            0x00000001 => {
                if body.len() < 8 {
                    malformed += 1;
                } else {
                    let lt = r16(body, 0, le) as u32;
                    let mut ts_num = 1_000u64;
                    let mut ts_den = 1u64;
                    let mut opt_pos = 8usize;
                    while opt_pos + 4 <= body.len() {
                        let code = r16(body, opt_pos, le);
                        let olen = r16(body, opt_pos + 2, le) as usize;
                        opt_pos += 4;
                        if code == 0 || opt_pos + olen > body.len() {
                            break;
                        }
                        if code == 9 {
                            let (n, d) = parse_tsresol_option(&body[opt_pos..opt_pos + olen]);
                            ts_num = n;
                            ts_den = d;
                        }
                        opt_pos = opt_pos.saturating_add(pad4(olen));
                    }
                    link_set.insert(lt);
                    interfaces.push(NgInterface {
                        link_type: lt,
                        ts_num,
                        ts_den,
                    });
                }
            }
            0x00000006 => {
                if body.len() < 20 {
                    malformed += 1;
                } else {
                    let iface_id = r32(body, 0, le) as usize;
                    let ts_high = r32(body, 4, le) as u64;
                    let ts_low = r32(body, 8, le) as u64;
                    let cap_len = r32(body, 12, le) as usize;
                    let orig_len = r32(body, 16, le);
                    if 20usize.saturating_add(cap_len) > body.len() {
                        malformed += 1;
                    } else if let Some(iface) = interfaces.get(iface_id) {
                        let raw_ts = (ts_high << 32) | ts_low;
                        packets.push(RawPacket {
                            index: packets.len() + 1,
                            ts_ns: iface.to_ns(raw_ts),
                            link_type: iface.link_type,
                            orig_len,
                            data: body[20..20 + cap_len].to_vec(),
                        });
                    } else {
                        malformed += 1;
                    }
                }
            }
            0x00000003 => {
                if body.len() < 4 || interfaces.is_empty() {
                    malformed += 1;
                } else {
                    let orig_len = r32(body, 0, le);
                    let take = (orig_len as usize).min(body.len() - 4);
                    packets.push(RawPacket {
                        index: packets.len() + 1,
                        ts_ns: 0,
                        link_type: interfaces[0].link_type,
                        orig_len,
                        data: body[4..4 + take].to_vec(),
                    });
                }
            }
            0x00000002 => {
                if body.len() >= 20 {
                    let iface_id = r16(body, 0, le) as usize;
                    let ts_high = r32(body, 4, le) as u64;
                    let ts_low = r32(body, 8, le) as u64;
                    let cap_len = r32(body, 12, le) as usize;
                    let orig_len = r32(body, 16, le);
                    if 20usize.saturating_add(cap_len) <= body.len() {
                        if let Some(iface) = interfaces.get(iface_id) {
                            packets.push(RawPacket {
                                index: packets.len() + 1,
                                ts_ns: iface.to_ns((ts_high << 32) | ts_low),
                                link_type: iface.link_type,
                                orig_len,
                                data: body[20..20 + cap_len].to_vec(),
                            });
                        }
                    } else {
                        malformed += 1;
                    }
                } else {
                    malformed += 1;
                }
            }
            _ => {}
        }
        pos += block_len;
    }

    if packets.is_empty() {
        return Err(CaptureError {
            code: "PARSE_ERROR",
            message: "no valid packets found in PCAPNG file".to_string(),
        });
    }

    Ok(ParsedCapture {
        format: CaptureFormat::PcapNg,
        link_types: link_set.into_iter().collect(),
        packets,
        malformed_packets: malformed,
        truncated_at_byte: truncated_at,
        limit_hit,
    })
}
