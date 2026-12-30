use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use edgetools_pcap_rs::deflate::{gzip_stored, inflate_gzip, inflate_raw};
use edgetools_pcap_rs::json::parse_json;
use edgetools_pcap_rs::md5::md5_hex;
use edgetools_pcap_rs::sandbox::is_valid_flat_filename;
use edgetools_pcap_rs::sha256::sha256_hex;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("edgetools_pcap_rs_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 20 + payload.len());
    // Ethernet
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4
    let ip_len = (20 + 20 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&ip_len.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(64);
    pkt.push(6);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    // TCP
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50);
    pkt.push(flags);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 8 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip_len = (20 + 8 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&ip_len.to_be_bytes());
    pkt.extend_from_slice(&2u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let ulen = (8 + payload.len()) as u16;
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&ulen.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn eth_ipv4_icmp(src_ip: [u8; 4], dst_ip: [u8; 4], icmp_type: u8, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 8 + payload.len());
    pkt.extend_from_slice(&[0; 12]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let ip_len = (20 + 8 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&ip_len.to_be_bytes());
    pkt.extend_from_slice(&3u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.push(64);
    pkt.push(1);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    pkt.push(icmp_type);
    pkt.push(0);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_pcap_le(packets: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // LE bytes: d4 c3 b2 a1
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    for (sec, usec, p) in packets {
        out.extend_from_slice(&sec.to_le_bytes());
        out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn build_pcapng(packets: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    // SHB
    let shb_len = 28u32;
    out.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
    out.extend_from_slice(&shb_len.to_le_bytes());
    out.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&shb_len.to_le_bytes());
    // IDB with if_tsresol=9 (nanoseconds)
    let idb_len = 28u32;
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // ETHERNET
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    // opt 9, len 1, value 9, pad 3
    out.extend_from_slice(&9u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&[9, 0, 0, 0]);
    out.extend_from_slice(&idb_len.to_le_bytes());
    for (ts, p) in packets {
        let pad = (4 - (p.len() % 4)) % 4;
        let blen = (32 + p.len() + pad) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&blen.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&(*ts as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(&blen.to_le_bytes());
    }
    out
}

fn build_tls_client_hello(sni: &str, alpn: &str) -> Vec<u8> {
    let mut sni_ext = Vec::new();
    let sni_b = sni.as_bytes();
    let list_len = (1 + 2 + sni_b.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_b);

    let mut alpn_ext = Vec::new();
    let alpn_b = alpn.as_bytes();
    alpn_ext.extend_from_slice(&((1 + alpn_b.len()) as u16).to_be_bytes());
    alpn_ext.push(alpn_b.len() as u8);
    alpn_ext.extend_from_slice(alpn_b);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_ext);
    // supported_groups (x25519)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // ec_point_formats
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    let mut hs_body = Vec::new();
    hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
    hs_body.extend_from_slice(&[0x42; 32]); // random
    hs_body.push(0); // session id len
    hs_body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f]); // cipher suites
    hs_body.extend_from_slice(&[0x01, 0x00]); // compression
    hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let hl = hs_body.len() as u32;
    hs.push((hl >> 16) as u8);
    hs.push((hl >> 8) as u8);
    hs.push(hl as u8);
    hs.extend_from_slice(&hs_body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_rich_pcap() -> (Vec<u8>, Vec<u8>) {
    let mut pkts = Vec::new();
    let gz_body = gzip_stored(b"hello_gzip_chunked_world");
    let chunked = format!("{:x}\r\n", gz_body.len())
        .into_bytes()
        .into_iter()
        .chain(gz_body.into_iter())
        .chain(b"\r\n0\r\n\r\n".iter().copied())
        .collect::<Vec<u8>>();

    let png_bytes = vec![
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
        0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82,
    ];
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(b"--BND\r\nContent-Disposition: form-data; name=\"f\"; filename=\"tiny.png\"\r\nContent-Type: image/png\r\n\r\n");
    mp_body.extend_from_slice(&png_bytes);
    mp_body.extend_from_slice(b"\r\n--BND--\r\n");
    let mut http_req = format!(
        "POST /upload HTTP/1.1\r\nHost: example.local\r\nAuthorization: Basic YWRtaW46czNjcjN0\r\nContent-Type: multipart/form-data; boundary=BND\r\nContent-Length: {}\r\n\r\n",
        mp_body.len()
    )
    .into_bytes();
    http_req.extend_from_slice(&mp_body);
    let mut http_res = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n".to_vec();
    http_res.extend_from_slice(&chunked);

    // TCP:0 HTTP
    pkts.push((1000, 100, eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 50000, 80, 100, 0, 0x02, b"")));
    pkts.push((1000, 200, eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 50000, 200, 101, 0x12, b"")));
    pkts.push((1000, 300, eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 2], 50000, 80, 101, 201, 0x18, &http_req)));
    pkts.push((1000, 400, eth_ipv4_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 50000, 201, 101 + http_req.len() as u32, 0x18, &http_res)));

    // TCP:1 FTP creds
    pkts.push((1001, 0, eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 3], 50001, 21, 1, 0, 0x18, b"USER alice\r\nPASS hunter2\r\n")));

    // TCP:2 TLS ClientHello
    let ch = build_tls_client_hello("secret.example.com", "h2");
    pkts.push((1002, 0, eth_ipv4_tcp([10, 0, 0, 1], [10, 0, 0, 4], 50002, 443, 1, 0, 0x18, &ch)));

    // UDP:0 DNS query + response with compression pointer
    let dns_q = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, b'a', b'b', b'c', 4, b't', b'e', b's', b't', 0,
        0x00, 0x01, 0x00, 0x01,
    ];
    let mut dns_r = vec![
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        3, b'a', b'b', b'c', 4, b't', b'e', b's', b't', 0,
        0x00, 0x01, 0x00, 0x01,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4,
    ];
    dns_r[1] = 0x34;
    pkts.push((1003, 0, eth_ipv4_udp([10, 0, 0, 1], [8, 8, 8, 8], 55555, 53, &dns_q)));
    pkts.push((1003, 500, eth_ipv4_udp([8, 8, 8, 8], [10, 0, 0, 1], 53, 55555, &dns_r)));

    // ICMP non-standard
    pkts.push((1004, 0, eth_ipv4_icmp([10, 0, 0, 1], [10, 0, 0, 9], 8, 1, b"COVERT_DATA_HERE")));

    (build_pcap_le(&pkts), png_bytes)
}

fn run_bin(stdin_json: &str, envs: &[(&str, &str)]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_edgetools-pcap-rs");
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn bin");
    child.stdin.as_mut().unwrap().write_all(stdin_json.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn unit_crypto_deflate_and_sandbox() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(md5_hex(b"rebeyond"), "e45e329feb5d925ba3f549b17b4b3dde");

    let gz = gzip_stored(b"edgeagents_test_payload_123456");
    assert_eq!(inflate_gzip(&gz, 1024).unwrap(), b"edgeagents_test_payload_123456");
    // Zip-bomb cap
    assert!(inflate_gzip(&gz, 4).is_err());

    // Fixed Huffman deflate sanity (from zlib: b"hello" => [0xcb,0x48,0xcd,0xc9,0xc9,0x07,0x00])
    assert_eq!(inflate_raw(&[0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00], 64).unwrap(), b"hello");

    assert!(is_valid_flat_filename("out_01.png"));
    assert!(!is_valid_flat_filename("../escape.png"));
    assert!(!is_valid_flat_filename(".hidden"));
    assert!(!is_valid_flat_filename("sub/dir.png"));
}

#[test]
fn e2e_all_five_actions_and_determinism() {
    let dir = temp_dir("e2e");
    let out_dir = dir.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let in_dir = dir.join("in");
    fs::create_dir_all(&in_dir).unwrap();
    let (pcap_bytes, expected_png) = build_rich_pcap();
    fs::write(in_dir.join("rich.pcap"), &pcap_bytes).unwrap();

    let envs = [
        ("EDGETOOLS_INPUT_DIR", in_dir.to_str().unwrap()),
        ("EDGETOOLS_OUTPUT_DIR", out_dir.to_str().unwrap()),
    ];

    // 1. validate (auto-select sole file!)
    let (code, stdout, stderr) = run_bin(r#"{"action":"validate"}"#, &envs);
    assert_eq!(code, 0, "stdout={} stderr={}", stdout, stderr);
    assert!(stdout.trim().len() <= 16384);
    assert!(!stdout.trim().contains('\n'));
    assert!(stderr.contains("\"percent\""));
    assert!(stderr.contains("\"message\""));
    let v = parse_json(stdout.trim()).unwrap();
    assert_eq!(v.get("status").unwrap().as_str(), Some("succeeded"));

    // 2. triage + byte-level determinism
    let (c1, s1, _) = run_bin(r#"{"action":"triage"}"#, &envs);
    let (c2, s2, _) = run_bin(r#"{"action":"triage"}"#, &envs);
    assert_eq!(c1, 0);
    assert_eq!(c2, 0);
    assert_eq!(s1, s2, "stdout must be 100% deterministic");
    assert!(s1.trim().len() <= 16384);
    let tj = parse_json(s1.trim()).unwrap();
    let res = tj.get("result").unwrap();
    assert_eq!(res.get("credentialCount").unwrap().as_u64(), Some(2));
    assert_eq!(res.get("extractableCount").unwrap().as_u64(), Some(1));

    // 3. query http, dns, tls, credentials, icmp, anomalies
    let (_, sq_http, _) = run_bin(r#"{"action":"query","kind":"http"}"#, &envs);
    assert!(sq_http.contains("\"resDecompressed\":true"));
    let (_, sq_dns, _) = run_bin(r#"{"action":"query","kind":"dns"}"#, &envs);
    assert!(sq_dns.contains("abc.test"));
    assert!(sq_dns.contains("1.2.3.4"));
    let (_, sq_tls, _) = run_bin(r#"{"action":"query","kind":"tls"}"#, &envs);
    assert!(sq_tls.contains("secret.example.com"));
    let (_, sq_cred, _) = run_bin(r#"{"action":"query","kind":"credentials"}"#, &envs);
    assert!(sq_cred.contains("hunter2"));
    assert!(sq_cred.contains("s3cr3t"));
    let (_, sq_icmp, _) = run_bin(r#"{"action":"query","kind":"icmp"}"#, &envs);
    assert!(sq_icmp.contains("COVERT_DATA_HERE"));

    // 4. stream
    let (cs, ss, _) = run_bin(r#"{"action":"stream","stream_id":"tcp:0","view":"http"}"#, &envs);
    assert_eq!(cs, 0);
    assert!(ss.contains("hello_gzip_chunked_world"));

    // 5. extract (lazy list vs export)
    let (ce_list, se_list, _) = run_bin(r#"{"action":"extract"}"#, &envs);
    assert_eq!(ce_list, 0);
    assert!(se_list.contains("\"exportedCount\":0"));
    let (ce_exp, se_exp, _) = run_bin(r#"{"action":"extract","outputs":["recovered.png"]}"#, &envs);
    assert_eq!(ce_exp, 0);
    assert!(se_exp.contains("recovered.png"));
    assert_eq!(fs::read(out_dir.join("recovered.png")).unwrap(), expected_png);

    // 6. Traversal & bad magic rejected with exit 3
    let (c_bad, s_bad, _) = run_bin(r#"{"action":"triage","input_file":"../etc/passwd"}"#, &envs);
    assert_eq!(c_bad, 3);
    assert!(s_bad.contains("\"status\":\"rejected\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pcapng_and_truncated_tolerance_and_overflow_budget() {
    let dir = temp_dir("pcapng_trunc");
    let in_dir = dir.join("in");
    let out_dir = dir.join("out");
    fs::create_dir_all(&in_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    // Generate 150 packets with distinct TCP streams to force > 16 KiB query output.
    let mut ng_pkts = Vec::new();
    for i in 0..150u16 {
        let payload = format!("GET /item_{:04}_long_path_padding_for_budget_test HTTP/1.1\r\nHost: host{}.local\r\n\r\n", i, i);
        ng_pkts.push((
            1_000_000_000u64 + (i as u64) * 1_000_000,
            eth_ipv4_tcp([10, 1, 0, 1], [10, 1, 0, 2], 40000 + i, 80, 1, 0, 0x18, payload.as_bytes()),
        ));
    }
    let mut ng_bytes = build_pcapng(&ng_pkts);
    // Append 5 trailing garbage bytes (simulate truncated capture).
    ng_bytes.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05]);
    fs::write(in_dir.join("many.pcapng"), &ng_bytes).unwrap();

    let envs = [
        ("EDGETOOLS_INPUT_DIR", in_dir.to_str().unwrap()),
        ("EDGETOOLS_OUTPUT_DIR", out_dir.to_str().unwrap()),
    ];

    let (cv, sv, _) = run_bin(r#"{"action":"validate"}"#, &envs);
    assert_eq!(cv, 0);
    assert!(sv.contains("\"format\":\"pcapng\""));
    assert!(sv.contains("\"truncatedAtByte\":"));

    let (cq, sq, _) = run_bin(r#"{"action":"query","kind":"conversations","limit":200}"#, &envs);
    assert_eq!(cq, 0);
    assert!(sq.trim().len() <= 16384, "stdout len {} exceeded 16384", sq.trim().len());
    let jq = parse_json(sq.trim()).unwrap();
    let budget = jq.get("result").and_then(|_| jq.get("budget")).unwrap();
    assert_eq!(budget.get("truncated").unwrap().as_bool(), Some(true));
    assert_eq!(budget.get("overflowFile").unwrap().as_str(), Some("query_full.json"));
    assert!(out_dir.join("query_full.json").is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ambiguous_input_and_cli_exit_2() {
    let dir = temp_dir("ambig");
    let in_dir = dir.join("in");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(in_dir.join("a.pcap"), b"1234").unwrap();
    fs::write(in_dir.join("b.pcap"), b"5678").unwrap();
    let envs = [("EDGETOOLS_INPUT_DIR", in_dir.to_str().unwrap())];
    let (c, s, _) = run_bin(r#"{"action":"triage"}"#, &envs);
    assert_eq!(c, 3);
    assert!(s.contains("AMBIGUOUS_INPUT"));

    let bin = env!("CARGO_BIN_EXE_edgetools-pcap-rs");
    let out = Command::new(bin).arg("--unknown-flag").output().unwrap();
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
