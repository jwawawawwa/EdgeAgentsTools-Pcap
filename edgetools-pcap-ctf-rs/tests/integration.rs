use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use edgetools_pcap_ctf_rs::crypto::{
    aes128_decrypt_block, aes128_encrypt_block, aes128_gcm_decrypt, hex_decode, md5_hex, sha256_hex,
};
use edgetools_pcap_ctf_rs::forensics::{inspect_java_class, inspect_java_serialized};
use edgetools_pcap_ctf_rs::json::parse_json;

fn run_stdin(json: &str, envs: &[(&str, &str)]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_edgetools-pcap-ctf-rs");
    let mut cmd = Command::new(bin);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in envs { cmd.env(k, v); }
    let mut child = cmd.spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(json.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_edgetools-pcap-ctf-rs");
    let out = Command::new(bin).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("edgetools_ctf_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn unit_fips197_aes128_md5_sha256() {
    // FIPS 197 Appendix B test vector
    let key: [u8; 16] = [0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c];
    let pt: [u8; 16]  = [0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34];
    let expected: [u8; 16] = [0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32];
    let ct = aes128_encrypt_block(&pt, &key);
    assert_eq!(ct, expected);
    assert_eq!(aes128_decrypt_block(&ct, &key), pt);

    assert_eq!(md5_hex(b"rebeyond"), "e45e329feb5d925ba3f549b17b4b3dde");
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // AES-128-GCM 12-byte IV and 16-byte IV (Shiro 1.4.2+) vectors
    let gkey: [u8; 16] = hex_decode("feffe9928665731c6d6a8f9467308308").unwrap().try_into().unwrap();
    let expected_pt = b"shiro-gcm-test-payload-hello-world!";
    let iv12 = hex_decode("cafebabefacedbaddecaf888").unwrap();
    let ct12 = hex_decode("e8da4595b6de15a283065c175851df760474e41358527e527ee122718eea442e518d392729dfb9aad67561a3d1e49cf2d1bce5").unwrap();
    assert_eq!(aes128_gcm_decrypt(&ct12, &gkey, &iv12).as_deref(), Some(&expected_pt[..]));
    let mut bad_ct12 = ct12.clone();
    *bad_ct12.last_mut().unwrap() ^= 1;
    assert_eq!(aes128_gcm_decrypt(&bad_ct12, &gkey, &iv12), None);

    let iv16 = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let ct16 = hex_decode("396a7dc8e63915fac434894657a7402653fb2e437536571a5512ab97bef59024e2cfc7ab09a26be7d8a8e7a21894cfb96fec4f").unwrap();
    assert_eq!(aes128_gcm_decrypt(&ct16, &gkey, &iv16).as_deref(), Some(&expected_pt[..]));
}

#[test]
fn unit_java_class_and_serialized_parsers() {
    // Build a minimal valid Java 8 (major 52) class file with a Long double-slot constant pool entry
    let mut c: Vec<u8> = Vec::new();
    c.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 52]);
    // cp_count = 10:
    // 1: Utf8 "x/Demo"
    // 2: Class -> 1
    // 3: Utf8 "java/lang/ClassLoader"
    // 4: Class -> 3
    // 5: Long (occupies slots 5 & 6)
    // 7: Utf8 "3c6e0b8a9c15224a"
    // 8: String -> 7
    // 9: Utf8 "javax/servlet/Filter"
    // 10: Class -> 9  (so cp_count = 11)
    c.extend_from_slice(&11u16.to_be_bytes());
    let push_utf8 = |buf: &mut Vec<u8>, s: &str| {
        buf.push(1);
        buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    push_utf8(&mut c, "x/Demo");
    c.push(7); c.extend_from_slice(&1u16.to_be_bytes());
    push_utf8(&mut c, "java/lang/ClassLoader");
    c.push(7); c.extend_from_slice(&3u16.to_be_bytes());
    c.push(5); c.extend_from_slice(&42u64.to_be_bytes()); // slots 5 & 6
    push_utf8(&mut c, "3c6e0b8a9c15224a");
    c.push(8); c.extend_from_slice(&7u16.to_be_bytes());
    push_utf8(&mut c, "javax/servlet/Filter");
    c.push(7); c.extend_from_slice(&9u16.to_be_bytes());
    // access, this=2, super=4, interfaces_count=1, iface=10
    c.extend_from_slice(&[0x00, 0x21, 0x00, 0x02, 0x00, 0x04, 0x00, 0x01, 0x00, 10]);
    // fields=0, methods=0, attrs=0
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0]);

    let rep = inspect_java_class(&c).expect("should parse valid Java class");
    assert_eq!(rep.this_class, "x/Demo");
    assert_eq!(rep.super_class, "java/lang/ClassLoader");
    assert_eq!(rep.interfaces, vec!["javax/servlet/Filter"]);
    assert_eq!(rep.extracted_keys, vec!["3c6e0b8a9c15224a"]);
    assert_eq!(rep.byte_len, c.len());

    // Serialized stream with gadget name
    let mut ser = vec![0xac, 0xed, 0x00, 0x05, 0x72];
    let gname = b"org.apache.commons.beanutils.BeanComparator";
    ser.extend_from_slice(&(gname.len() as u16).to_be_bytes());
    ser.extend_from_slice(gname);
    let srep = inspect_java_serialized(&ser).expect("should parse serialized stream");
    assert!(srep.gadgets.iter().any(|g| g == "BeanComparator"));
}

#[test]
fn e2e_all_12_ctf_samples_and_edgetools_contract() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let samples = manifest_dir.join("samples");
    assert!(samples.join("01_http_gzip_chunked_upload.pcap").is_file(), "run `cargo run --example gen_ctf_samples` first");

    let out_dir = temp_dir("bundle");

    // 01: HTTP gzip + chunked + multipart upload carving
    let (c, s, err) = run_stdin(&format!(r#"{{"action":"triage","input_file":"{}"}}"#, samples.join("01_http_gzip_chunked_upload.pcap").to_str().unwrap().replace('\\', "\\\\")), &[]);
    assert_eq!(c, 0);
    assert!(s.trim().len() <= 16384);
    assert!(!s.trim().contains('\n'));
    assert!(err.contains("\"percent\"") && err.contains("\"message\""));
    assert!(s.contains("flag{gzip_chunked_ok}"), "01 triage: {}", s);
    // Determinism check
    let (_, s2, _) = run_stdin(&format!(r#"{{"action":"triage","input_file":"{}"}}"#, samples.join("01_http_gzip_chunked_upload.pcap").to_str().unwrap().replace('\\', "\\\\")), &[]);
    assert_eq!(s, s2);
    let (cc, sc, _) = run_cli(&["carve", samples.join("01_http_gzip_chunked_upload.pcap").to_str().unwrap(), "-o", out_dir.to_str().unwrap()]);
    assert_eq!(cc, 0, "{}", sc);
    assert!(out_dir.join("flag.zip").is_file() && out_dir.join("pic.png").is_file());

    // 02: HTTP 206 Range reassembly
    let (c, s, _) = run_cli(&["triage", samples.join("02_http_range_206_reassembly.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{http_206_range_stitched_ok}"), "02: {}", s);

    // 03: Boolean blind SQLi
    let (c, s, _) = run_cli(&["sqli", samples.join("03_blind_sqli_boolean.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{boolean_sqli_solved}"), "03: {}", s);

    // 04: Time-based blind SQLi
    let (c, s, _) = run_cli(&["sqli", samples.join("04_blind_sqli_time.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{time_sqli_ok}"), "04: {}", s);

    // 05: Webshell AntSword + Behinder (default rebeyond key)
    let (c, s, _) = run_cli(&["webshell", samples.join("05_webshell_antsword_behinder.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("ANTSWORD") && s.contains("flag{antsword_decoded}"), "05 ant: {}", s);
    assert!(s.contains("BEHINDER") && s.contains("flag{behinder_aes_cracked}"), "05 beh: {}", s);

    // 06: Webshell Godzilla (custom key)
    let (c, s, _) = run_cli(&["webshell", samples.join("06_webshell_godzilla.pcap").to_str().unwrap(), "--key", "godzilla_key", "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("GODZILLA") && s.contains("flag{godzilla_cracked}"), "06: {}", s);

    // 07: DNS hex exfil
    let (c, s, _) = run_cli(&["dns", samples.join("07_dns_exfil_hex.pcapng").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{dns_exfil_reassembled}"), "07: {}", s);

    // 08: ICMP covert payload
    let (c, s, _) = run_cli(&["icmp", samples.join("08_icmp_covert_payload_len.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{icmp_covert_channel}"), "08: {}", s);

    // 09: USBPcap keyboard replay (with backspace typo correction!)
    let (c, s, _) = run_cli(&["usb", samples.join("09_usb_keyboard_usbpcap.pcapng").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{Usb_Key_Replay_2026!}"), "09: {}", s);

    // 10: Linux USBMon mouse -> SVG + CSV
    let mouse_out = temp_dir("mouse");
    let (c, s, _) = run_cli(&["mouse", samples.join("10_usb_mouse_linux_usbmon.pcap").to_str().unwrap(), "-o", mouse_out.to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0, "10: {}", s);
    let svg = fs::read_to_string(mouse_out.join("mouse_01.svg")).unwrap();
    assert!(svg.contains("<svg") && svg.contains("<polyline") && svg.contains("#111827"));
    assert!(mouse_out.join("mouse_01.csv").is_file());

    // 11: FTP PASV + SMTP MIME attachment
    let (c, s, _) = run_cli(&["ftp", samples.join("11_ftp_pasv_and_smtp_mime.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("flag{ftp_pasv_recovered}"), "11 ftp: {}", s);
    assert!(s.contains("flag{smtp_mime_attachment}"), "11 smtp: {}", s);

    // 12: TTL 2-bit covert + 3-layer URL->Base64->XOR decode
    let (c, s, _) = run_cli(&["all", samples.join("12_header_ttl_timing_multilayer.pcap").to_str().unwrap(), "--no-color"]);
    assert_eq!(c, 0);
    assert!(s.contains("HiCTF!"), "12 ttl: {}", s);
    assert!(s.contains("flag{covert_master}"), "12 multi: {}", s);

    // Sandbox traversal rejection (exit 3) + unknown flag (exit 2)
    let (cb, sb, _) = run_stdin(r#"{"action":"triage","input_file":"../../secret.pcap"}"#, &[("EDGETOOLS_INPUT_DIR", samples.to_str().unwrap())]);
    assert_eq!(cb, 3);
    let jb = parse_json(sb.trim()).unwrap();
    assert_eq!(jb.get("status").unwrap().as_str(), Some("rejected"));

    let (ce, _, _) = run_cli(&["--no-such-flag"]);
    assert_eq!(ce, 2);

    let _ = fs::remove_dir_all(&out_dir);
    let _ = fs::remove_dir_all(&mouse_out);
}

#[test]
fn unit_glued_flag_detection() {
    use edgetools_pcap_ctf_rs::ctf_hunt::find_flags_in_text;
    let s = "ubuntu:$6$LhHRomTE$M7C4n84UcFLAG{xx2b8a_6mm64c_fsociety}::";
    assert_eq!(find_flags_in_text(s, None), vec!["FLAG{xx2b8a_6mm64c_fsociety}"]);
    assert_eq!(find_flags_in_text("prefixMYCTF{abc_123}", Some("MYCTF")), vec!["MYCTF{abc_123}"]);
    assert!(find_flags_in_text("somewordflag{nope}", None).is_empty());
    assert_eq!(find_flags_in_text("result: flag{ok_123}", None), vec!["flag{ok_123}"]);
}
