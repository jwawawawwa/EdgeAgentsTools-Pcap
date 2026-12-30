//! Zero-dependency, pure-Rust, dual-mode CTFer pcap/pcapng forensic engine.

pub mod carve;
pub mod cli_render;
pub mod crypto;
pub mod ctf_hunt;
pub mod deflate;
pub mod dns_icmp;
pub mod engine;
pub mod forensics;
pub mod http;
pub mod json;
pub mod net;
pub mod pcap;
pub mod progress;
pub mod request;
pub mod sandbox;
pub mod usb;

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const TOOL_ID: &str = "edgetools-pcap-ctf-rs";
pub const TOOL_VERSION: &str = "0.1.0";

pub const MAX_STDOUT_BYTES: usize = 16 * 1024;
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_PACKETS: usize = 200_000;
pub const MAX_STREAMS: usize = 4_096;
pub const MAX_STREAM_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_OUTPUT_FILES: usize = 8;
pub const MAX_QUERY_LIMIT: usize = 200;
pub const DEFAULT_QUERY_LIMIT: usize = 50;
pub const MIN_STREAM_LENGTH: usize = 16;
pub const MAX_STREAM_LENGTH: usize = 4096;
pub const DEFAULT_STREAM_LENGTH: usize = 1024;
