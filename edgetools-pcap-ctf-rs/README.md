# edgetools-pcap-ctf-rs

[仓库中文首页](../README.md) | [Repository English README](../README.en.md)

面向 **CTF 竞赛与安全取证** 的双模分支引擎（同时支撑单文件图形化工作台 `edgetools-pcap-webui`）；如需 [EdgeAgentsTools](https://edgetools.xyz) 平台官方参考精简引擎，请查看 [edgetools-pcap-rs](../edgetools-pcap-rs/README.md)。

Zero-dependency, pure-Rust **dual-mode** PCAP/PCAPNG forensic & covert-channel engine:
- **EdgeTools `cli-json` mode** (no CLI args or `--stdin`): strict `<= 16 KiB` single-line deterministic JSON, NDJSON stderr progress (`percent` + `message`), exit `0/2/3`, `FROM scratch` non-root OCI image.
- **CTFer CLI mode** (pass a file/command): instant colorized triage, `[FLAG HITS]`, `[HIGH-SIGNAL ALERTS]`, `[NEXT COMMANDS]`, short aliases, and `all -o out/` bundle export.

## Quick Cheatsheet
```powershell
$bin = ".\target\release\edgetools-pcap-ctf-rs.exe"
& $bin samples\01_http_gzip_chunked_upload.pcap              # Instant triage
& $bin all samples\01_http_gzip_chunked_upload.pcap -o out   # Export everything
& $bin sqli samples\03_blind_sqli_boolean.pcap               # Boolean/time blind SQLi solver
& $bin webshell samples\05_webshell_antsword_behinder.pcap   # AntSword + Behinder
& $bin webshell samples\06_webshell_godzilla.pcap --key godzilla_key
& $bin dns samples\07_dns_exfil_hex.pcapng                   # DNS subdomain exfil reassembly
& $bin icmp samples\08_icmp_covert_payload_len.pcap          # ICMP payload/len/TTL covert
& $bin usb samples\09_usb_keyboard_usbpcap.pcapng            # HID keyboard replay (Shift/Caps/BS)
& $bin mouse samples\10_usb_mouse_linux_usbmon.pcap -o out   # HID mouse -> SVG + CSV
& $bin ftp samples\11_ftp_pasv_and_smtp_mime.pcap            # FTP PASV + SMTP MIME attachments
& $bin timing samples\12_header_ttl_timing_multilayer.pcap   # TTL 2-bit + timing + 4-layer decode
```

## Build Demo Samples
```powershell
cargo run --example gen_ctf_samples
```

## Docker Zero-Trust Smoke Test
```sh
docker build -t edgetools-pcap-ctf-rs:0.1.0 .
echo '{"action":"triage"}' | docker run --rm -i --read-only --network none --user 65532:65532 -v "$PWD/samples:/inputs:ro" edgetools-pcap-ctf-rs:0.1.0
```
*(Note: `samples/` and `examples/` are in `.dockerignore` and never bundled into the image or the Release `.exe`.)*

## License
Copyright (C) 2026 jwawawawwa — `PolyForm Noncommercial 1.0.0` + Supplementary Share-Alike Terms ([../LICENSE](../LICENSE)).
