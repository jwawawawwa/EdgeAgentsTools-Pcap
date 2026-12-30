//! L2/L3/L4 packet decoder and deterministic TCP/UDP stream reassembler.

use std::collections::{BTreeMap, BTreeSet};

use crate::pcap::RawPacket;
use crate::{MAX_STREAMS, MAX_STREAM_BYTES};

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportProto {
    Tcp,
    Udp,
}

impl TransportProto {
    pub fn as_str(self) -> &'static str {
        match self {
            TransportProto::Tcp => "tcp",
            TransportProto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone)]
pub enum L4Info {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload_offset: usize,
        payload_len: usize,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        payload_offset: usize,
        payload_len: usize,
    },
    Icmp {
        is_v6: bool,
        icmp_type: u8,
        code: u8,
        ident: u16,
        seq: u16,
        payload_offset: usize,
        payload_len: usize,
    },
    Arp {
        op: u16,
        sender_ip: String,
        target_ip: String,
    },
    Other {
        ip_proto: u8,
        payload_offset: usize,
        payload_len: usize,
    },
}

#[derive(Debug, Clone)]
pub struct DecodedPacket {
    pub index: usize,
    pub ts_ns: u64,
    pub orig_len: u32,
    pub cap_len: usize,
    pub src_ip: String,
    pub dst_ip: String,
    pub ttl: u8,
    pub ip_id: u16,
    pub l4: L4Info,
    pub stream_id: Option<String>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StreamData {
    pub id: String,
    pub proto: TransportProto,
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
    pub first_pkt: usize,
    pub last_pkt: usize,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub packet_count: usize,
    pub total_bytes: usize,
    pub retransmissions: usize,
    pub rst_count: usize,
    pub syn_seen: bool,
    pub fin_seen: bool,
    pub c2s: Vec<u8>,
    pub s2c: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    proto: TransportProto,
    a_ip: String,
    a_port: u16,
    b_ip: String,
    b_port: u16,
}

impl FlowKey {
    fn canonical(
        proto: TransportProto,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
    ) -> (Self, bool) {
        let left = (src_ip, src_port);
        let right = (dst_ip, dst_port);
        if left <= right {
            (
                Self {
                    proto,
                    a_ip: src_ip.to_string(),
                    a_port: src_port,
                    b_ip: dst_ip.to_string(),
                    b_port: dst_port,
                },
                true,
            )
        } else {
            (
                Self {
                    proto,
                    a_ip: dst_ip.to_string(),
                    a_port: dst_port,
                    b_ip: src_ip.to_string(),
                    b_port: src_port,
                },
                false,
            )
        }
    }
}

struct TcpDirState {
    base_seq: Option<u32>,
    next_rel: u64,
    seen_seqs: BTreeSet<u32>,
    pending: BTreeMap<u64, Vec<u8>>,
    buf: Vec<u8>,
    retrans: usize,
    truncated: bool,
}

impl TcpDirState {
    fn new() -> Self {
        Self {
            base_seq: None,
            next_rel: 0,
            seen_seqs: BTreeSet::new(),
            pending: BTreeMap::new(),
            buf: Vec::new(),
            retrans: 0,
            truncated: false,
        }
    }

    fn push_segment(&mut self, seq: u32, flags: u8, payload: &[u8]) {
        if self.base_seq.is_none() {
            if flags & TCP_SYN != 0 {
                self.base_seq = Some(seq.wrapping_add(1));
                self.next_rel = 0;
            } else {
                self.base_seq = Some(seq);
                self.next_rel = 0;
            }
        }
        if payload.is_empty() {
            return;
        }
        if !self.seen_seqs.insert(seq) {
            self.retrans += 1;
            return;
        }
        let base = self.base_seq.unwrap();
        let rel = seq.wrapping_sub(base) as u64;
        // Guard against implausible sequence wrap jumps (> 16 MiB).
        if rel > 16 * 1024 * 1024 && self.next_rel < 1024 * 1024 {
            return;
        }
        let seg_end = rel.saturating_add(payload.len() as u64);
        if seg_end <= self.next_rel {
            self.retrans += 1;
            return;
        }
        let (adj_rel, slice) = if rel < self.next_rel {
            let skip = (self.next_rel - rel) as usize;
            if skip >= payload.len() {
                self.retrans += 1;
                return;
            }
            (self.next_rel, &payload[skip..])
        } else {
            (rel, payload)
        };

        if adj_rel == self.next_rel {
            self.append(slice);
            self.next_rel += slice.len() as u64;
            self.flush_pending();
        } else if self.pending.len() < 128 {
            self.pending.insert(adj_rel, slice.to_vec());
        } else {
            self.truncated = true;
        }
    }

    fn flush_pending(&mut self) {
        loop {
            let first_key = self.pending.keys().next().copied();
            let Some(k) = first_key else {
                break;
            };
            if k > self.next_rel {
                break;
            }
            let seg = self.pending.remove(&k).unwrap();
            let overlap = (self.next_rel - k) as usize;
            if overlap < seg.len() {
                let tail = &seg[overlap..];
                self.append(tail);
                self.next_rel += tail.len() as u64;
            }
        }
    }

    fn append(&mut self, data: &[u8]) {
        if self.buf.len() >= MAX_STREAM_BYTES {
            self.truncated = true;
            return;
        }
        let room = MAX_STREAM_BYTES - self.buf.len();
        if data.len() > room {
            self.buf.extend_from_slice(&data[..room]);
            self.truncated = true;
        } else {
            self.buf.extend_from_slice(data);
        }
    }
}

struct StreamBuilder {
    id: String,
    proto: TransportProto,
    client_is_a: bool,
    client_ip: String,
    client_port: u16,
    server_ip: String,
    server_port: u16,
    first_pkt: usize,
    last_pkt: usize,
    first_ts_ns: u64,
    last_ts_ns: u64,
    packet_count: usize,
    total_bytes: usize,
    rst_count: usize,
    syn_seen: bool,
    fin_seen: bool,
    c2s_tcp: TcpDirState,
    s2c_tcp: TcpDirState,
    c2s_udp: Vec<u8>,
    s2c_udp: Vec<u8>,
    udp_truncated: bool,
}

#[derive(Debug, Clone)]
pub struct NetworkAnalysis {
    pub packets: Vec<DecodedPacket>,
    pub streams: Vec<StreamData>,
    pub protocol_counts: BTreeMap<String, usize>,
    pub total_bytes: u64,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub stream_limit_hit: bool,
}

fn fmt_ipv4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn fmt_ipv6(b: &[u8]) -> String {
    let mut parts = [0u16; 8];
    for i in 0..8 {
        parts[i] = u16::from_be_bytes([b[i * 2], b[i * 2 + 1]]);
    }
    format!(
        "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
        parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]
    )
}

pub fn format_tcp_flags(flags: u8) -> String {
    let mut s = String::new();
    if flags & TCP_SYN != 0 { s.push('S'); }
    if flags & TCP_ACK != 0 { s.push('A'); }
    if flags & TCP_PSH != 0 { s.push('P'); }
    if flags & TCP_FIN != 0 { s.push('F'); }
    if flags & TCP_RST != 0 { s.push('R'); }
    if flags & TCP_URG != 0 { s.push('U'); }
    if s.is_empty() { s.push('.'); }
    s
}

/// Unwraps L2 header into `(ethertype, l3_offset)`.
fn strip_l2(link_type: u32, frame: &[u8]) -> Option<(u16, usize)> {
    match link_type {
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let mut eth = u16::from_be_bytes([frame[12], frame[13]]);
            let mut off = 14usize;
            for _ in 0..3 {
                if matches!(eth, 0x8100 | 0x88a8 | 0x9100) {
                    if off + 4 > frame.len() {
                        return None;
                    }
                    eth = u16::from_be_bytes([frame[off + 2], frame[off + 3]]);
                    off += 4;
                } else {
                    break;
                }
            }
            Some((eth, off))
        }
        0 | 108 => {
            if frame.len() < 4 {
                return None;
            }
            let af_le = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            let af_be = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
            if af_le == 2 || af_be == 2 {
                Some((0x0800, 4))
            } else if matches!(af_le, 10 | 24 | 28 | 30) || matches!(af_be, 10 | 24 | 28 | 30) {
                Some((0x86dd, 4))
            } else {
                None
            }
        }
        101 | 228 | 229 => {
            if frame.is_empty() {
                return None;
            }
            match frame[0] >> 4 {
                4 => Some((0x0800, 0)),
                6 => Some((0x86dd, 0)),
                _ => None,
            }
        }
        113 => {
            if frame.len() < 16 {
                return None;
            }
            let eth = u16::from_be_bytes([frame[14], frame[15]]);
            Some((eth, 16))
        }
        276 => {
            if frame.len() < 20 {
                return None;
            }
            let eth = u16::from_be_bytes([frame[0], frame[1]]);
            Some((eth, 20))
        }
        _ => None,
    }
}

pub fn analyze_network(raw_packets: &[RawPacket]) -> NetworkAnalysis {
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let first_ts_ns = raw_packets.first().map(|p| p.ts_ns).unwrap_or(0);
    let last_ts_ns = raw_packets.last().map(|p| p.ts_ns).unwrap_or(0);

    let mut flow_map: BTreeMap<FlowKey, usize> = BTreeMap::new();
    let mut builders: Vec<StreamBuilder> = Vec::new();
    let mut tcp_seq_id = 0usize;
    let mut udp_seq_id = 0usize;
    let mut stream_limit_hit = false;

    let mut decoded_packets = Vec::with_capacity(raw_packets.len());

    for rp in raw_packets {
        total_bytes = total_bytes.saturating_add(rp.data.len() as u64);

        if matches!(rp.link_type, 189 | 220 | 249) {
            *protocol_counts.entry("USB".to_string()).or_insert(0) += 1;
            continue;
        }

        let Some((ethertype, l3_off)) = strip_l2(rp.link_type, &rp.data) else {
            *protocol_counts.entry("OTHER_L2".to_string()).or_insert(0) += 1;
            continue;
        };

        let l3 = &rp.data[l3_off..];
        let (src_ip, dst_ip, ttl, ip_id, ip_proto, l4_off, l4_end) = match ethertype {
            0x0800 => {
                if l3.len() < 20 || (l3[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((l3[0] & 0x0f) as usize) * 4;
                if ihl < 20 || ihl > l3.len() {
                    continue;
                }
                let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
                let end = if total_len >= ihl {
                    (l3_off + total_len).min(rp.data.len())
                } else {
                    rp.data.len()
                };
                *protocol_counts.entry("IPv4".to_string()).or_insert(0) += 1;
                (
                    fmt_ipv4(&l3[12..16]),
                    fmt_ipv4(&l3[16..20]),
                    l3[8],
                    u16::from_be_bytes([l3[4], l3[5]]),
                    l3[9],
                    l3_off + ihl,
                    end,
                )
            }
            0x86dd => {
                if l3.len() < 40 || (l3[0] >> 4) != 6 {
                    continue;
                }
                *protocol_counts.entry("IPv6".to_string()).or_insert(0) += 1;
                let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
                let end = (l3_off + 40 + payload_len).min(rp.data.len());
                let mut nh = l3[6];
                let mut off = l3_off + 40;
                for _ in 0..4 {
                    if matches!(nh, 0 | 43 | 60) && off + 2 <= end {
                        let next = rp.data[off];
                        let hdr_len = (rp.data[off + 1] as usize + 1) * 8;
                        if off + hdr_len > end {
                            break;
                        }
                        nh = next;
                        off += hdr_len;
                    } else if nh == 44 && off + 8 <= end {
                        nh = rp.data[off];
                        off += 8;
                    } else {
                        break;
                    }
                }
                (
                    fmt_ipv6(&l3[8..24]),
                    fmt_ipv6(&l3[24..40]),
                    l3[7],
                    0,
                    nh,
                    off,
                    end,
                )
            }
            0x0806 => {
                *protocol_counts.entry("ARP".to_string()).or_insert(0) += 1;
                if l3.len() >= 28 {
                    let op = u16::from_be_bytes([l3[6], l3[7]]);
                    decoded_packets.push(DecodedPacket {
                        index: rp.index,
                        ts_ns: rp.ts_ns,
                        orig_len: rp.orig_len,
                        cap_len: rp.data.len(),
                        src_ip: fmt_ipv4(&l3[14..18]),
                        dst_ip: fmt_ipv4(&l3[24..28]),
                        ttl: 0,
                        ip_id: 0,
                        l4: L4Info::Arp {
                            op,
                            sender_ip: fmt_ipv4(&l3[14..18]),
                            target_ip: fmt_ipv4(&l3[24..28]),
                        },
                        stream_id: None,
                        payload: Vec::new(),
                    });
                }
                continue;
            }
            _ => {
                *protocol_counts.entry("OTHER_L3".to_string()).or_insert(0) += 1;
                continue;
            }
        };

        if l4_off >= l4_end {
            continue;
        }
        let l4_slice = &rp.data[l4_off..l4_end];
        let mut stream_id: Option<String> = None;

        let (l4, payload) = match ip_proto {
            6 => {
                if l4_slice.len() < 20 {
                    continue;
                }
                let src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
                let dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
                let seq = u32::from_be_bytes([l4_slice[4], l4_slice[5], l4_slice[6], l4_slice[7]]);
                let ack = u32::from_be_bytes([l4_slice[8], l4_slice[9], l4_slice[10], l4_slice[11]]);
                let data_off = ((l4_slice[12] >> 4) as usize) * 4;
                if data_off < 20 || data_off > l4_slice.len() {
                    continue;
                }
                let flags = l4_slice[13];
                let window = u16::from_be_bytes([l4_slice[14], l4_slice[15]]);
                let payload = &l4_slice[data_off..];
                *protocol_counts.entry("TCP".to_string()).or_insert(0) += 1;

                let (fkey, is_a) =
                    FlowKey::canonical(TransportProto::Tcp, &src_ip, src_port, &dst_ip, dst_port);
                let builder_idx = if let Some(&idx) = flow_map.get(&fkey) {
                    Some(idx)
                } else if builders.len() < MAX_STREAMS {
                    let id = format!("tcp:{}", tcp_seq_id);
                    tcp_seq_id += 1;
                    let idx = builders.len();
                    flow_map.insert(fkey, idx);
                    builders.push(StreamBuilder {
                        id,
                        proto: TransportProto::Tcp,
                        client_is_a: is_a,
                        client_ip: src_ip.clone(),
                        client_port: src_port,
                        server_ip: dst_ip.clone(),
                        server_port: dst_port,
                        first_pkt: rp.index,
                        last_pkt: rp.index,
                        first_ts_ns: rp.ts_ns,
                        last_ts_ns: rp.ts_ns,
                        packet_count: 0,
                        total_bytes: 0,
                        rst_count: 0,
                        syn_seen: false,
                        fin_seen: false,
                        c2s_tcp: TcpDirState::new(),
                        s2c_tcp: TcpDirState::new(),
                        c2s_udp: Vec::new(),
                        s2c_udp: Vec::new(),
                        udp_truncated: false,
                    });
                    Some(idx)
                } else {
                    stream_limit_hit = true;
                    None
                };

                if let Some(idx) = builder_idx {
                    let b = &mut builders[idx];
                    // If first packet was SYN+ACK from server, orient client accurately.
                    if b.packet_count == 0 && (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
                        b.client_is_a = !is_a;
                        std::mem::swap(&mut b.client_ip, &mut b.server_ip);
                        std::mem::swap(&mut b.client_port, &mut b.server_port);
                    }
                    b.packet_count += 1;
                    b.total_bytes = b.total_bytes.saturating_add(payload.len());
                    b.last_pkt = rp.index;
                    b.last_ts_ns = rp.ts_ns;
                    if flags & TCP_SYN != 0 { b.syn_seen = true; }
                    if flags & TCP_FIN != 0 { b.fin_seen = true; }
                    if flags & TCP_RST != 0 { b.rst_count += 1; }
                    let from_client = is_a == b.client_is_a;
                    if from_client {
                        b.c2s_tcp.push_segment(seq, flags, payload);
                    } else {
                        b.s2c_tcp.push_segment(seq, flags, payload);
                    }
                    stream_id = Some(b.id.clone());
                }

                (
                    L4Info::Tcp {
                        src_port,
                        dst_port,
                        seq,
                        ack,
                        flags,
                        window,
                        payload_offset: l4_off + data_off,
                        payload_len: payload.len(),
                    },
                    payload.to_vec(),
                )
            }
            17 => {
                if l4_slice.len() < 8 {
                    continue;
                }
                let src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
                let dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
                let udp_len = u16::from_be_bytes([l4_slice[4], l4_slice[5]]) as usize;
                let end = if udp_len >= 8 { udp_len.min(l4_slice.len()) } else { l4_slice.len() };
                let payload = &l4_slice[8..end];
                *protocol_counts.entry("UDP".to_string()).or_insert(0) += 1;

                let (fkey, is_a) =
                    FlowKey::canonical(TransportProto::Udp, &src_ip, src_port, &dst_ip, dst_port);
                let builder_idx = if let Some(&idx) = flow_map.get(&fkey) {
                    Some(idx)
                } else if builders.len() < MAX_STREAMS {
                    let id = format!("udp:{}", udp_seq_id);
                    udp_seq_id += 1;
                    let idx = builders.len();
                    flow_map.insert(fkey, idx);
                    builders.push(StreamBuilder {
                        id,
                        proto: TransportProto::Udp,
                        client_is_a: is_a,
                        client_ip: src_ip.clone(),
                        client_port: src_port,
                        server_ip: dst_ip.clone(),
                        server_port: dst_port,
                        first_pkt: rp.index,
                        last_pkt: rp.index,
                        first_ts_ns: rp.ts_ns,
                        last_ts_ns: rp.ts_ns,
                        packet_count: 0,
                        total_bytes: 0,
                        rst_count: 0,
                        syn_seen: false,
                        fin_seen: false,
                        c2s_tcp: TcpDirState::new(),
                        s2c_tcp: TcpDirState::new(),
                        c2s_udp: Vec::new(),
                        s2c_udp: Vec::new(),
                        udp_truncated: false,
                    });
                    Some(idx)
                } else {
                    stream_limit_hit = true;
                    None
                };

                if let Some(idx) = builder_idx {
                    let b = &mut builders[idx];
                    b.packet_count += 1;
                    b.total_bytes = b.total_bytes.saturating_add(payload.len());
                    b.last_pkt = rp.index;
                    b.last_ts_ns = rp.ts_ns;
                    let target = if is_a == b.client_is_a {
                        &mut b.c2s_udp
                    } else {
                        &mut b.s2c_udp
                    };
                    if target.len() + payload.len() <= MAX_STREAM_BYTES {
                        target.extend_from_slice(payload);
                    } else {
                        let room = MAX_STREAM_BYTES.saturating_sub(target.len());
                        target.extend_from_slice(&payload[..room]);
                        b.udp_truncated = true;
                    }
                    stream_id = Some(b.id.clone());
                }

                (
                    L4Info::Udp {
                        src_port,
                        dst_port,
                        payload_offset: l4_off + 8,
                        payload_len: payload.len(),
                    },
                    payload.to_vec(),
                )
            }
            1 | 58 => {
                if l4_slice.len() < 4 {
                    continue;
                }
                let is_v6 = ip_proto == 58;
                *protocol_counts
                    .entry(if is_v6 { "ICMPv6" } else { "ICMP" }.to_string())
                    .or_insert(0) += 1;
                let icmp_type = l4_slice[0];
                let code = l4_slice[1];
                let (ident, seq, hdr_len) = if l4_slice.len() >= 8 {
                    (
                        u16::from_be_bytes([l4_slice[4], l4_slice[5]]),
                        u16::from_be_bytes([l4_slice[6], l4_slice[7]]),
                        8usize,
                    )
                } else {
                    (0, 0, 4usize)
                };
                let payload = &l4_slice[hdr_len..];
                (
                    L4Info::Icmp {
                        is_v6,
                        icmp_type,
                        code,
                        ident,
                        seq,
                        payload_offset: l4_off + hdr_len,
                        payload_len: payload.len(),
                    },
                    payload.to_vec(),
                )
            }
            other => {
                *protocol_counts.entry(format!("IP_PROTO_{}", other)).or_insert(0) += 1;
                (
                    L4Info::Other {
                        ip_proto: other,
                        payload_offset: l4_off,
                        payload_len: l4_slice.len(),
                    },
                    l4_slice.to_vec(),
                )
            }
        };

        decoded_packets.push(DecodedPacket {
            index: rp.index,
            ts_ns: rp.ts_ns,
            orig_len: rp.orig_len,
            cap_len: rp.data.len(),
            src_ip,
            dst_ip,
            ttl,
            ip_id,
            l4,
            stream_id,
            payload,
        });
    }

    let streams = builders
        .into_iter()
        .map(|b| {
            let (c2s, s2c, retrans, truncated) = match b.proto {
                TransportProto::Tcp => (
                    b.c2s_tcp.buf,
                    b.s2c_tcp.buf,
                    b.c2s_tcp.retrans + b.s2c_tcp.retrans,
                    b.c2s_tcp.truncated || b.s2c_tcp.truncated,
                ),
                TransportProto::Udp => (b.c2s_udp, b.s2c_udp, 0, b.udp_truncated),
            };
            StreamData {
                id: b.id,
                proto: b.proto,
                client_ip: b.client_ip,
                client_port: b.client_port,
                server_ip: b.server_ip,
                server_port: b.server_port,
                first_pkt: b.first_pkt,
                last_pkt: b.last_pkt,
                first_ts_ns: b.first_ts_ns,
                last_ts_ns: b.last_ts_ns,
                packet_count: b.packet_count,
                total_bytes: b.total_bytes,
                retransmissions: retrans,
                rst_count: b.rst_count,
                syn_seen: b.syn_seen,
                fin_seen: b.fin_seen,
                c2s,
                s2c,
                truncated,
            }
        })
        .collect();

    NetworkAnalysis {
        packets: decoded_packets,
        streams,
        protocol_counts,
        total_bytes,
        first_ts_ns,
        last_ts_ns,
        stream_limit_hit,
    }
}
