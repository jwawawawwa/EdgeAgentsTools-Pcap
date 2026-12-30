# EdgeAgentsTools PCAP / PCAPNG Forensic Suite

[简体中文](README.md) | **English**

[![Release](https://img.shields.io/badge/release-v1.0.0-2f81f7)](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0)
[![Platform](https://img.shields.io/badge/platform-Windows%20x86__64%20%7C%20OCI-444c56)](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0)
[![Rust](https://img.shields.io/badge/built%20with-Pure%20Rust-dea584)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/external%20deps-0-3fb950)](edgetools-pcap-rs/Cargo.toml)
[![EdgeAgentsTools](https://img.shields.io/badge/EdgeAgentsTools-edgetools.xyz-8957e5)](https://edgetools.xyz)
[![License](https://img.shields.io/badge/license-Noncommercial%20%2B%20Share--Alike-d29922)](LICENSE)

This repository ships two closely related, **offline, zero-dependency, pure-Rust** components:

1. **Official Reference Tool for [EdgeAgentsTools](https://edgetools.xyz)** — `edgetools-pcap-rs`: the reference PCAP/PCAPNG static analyzer built for AI agents and zero-trust sandboxes. It strictly implements the [EdgeAgentsTools](https://edgetools.xyz) `cli-json` stdin protocol, a 16 KiB deterministic JSON stdout budget, read-only offline OCI container isolation, and structured exit codes.
2. **CTF & Personal Forensics Branch** — `edgetools-pcap-ctf-rs` and `edgetools-pcap-webui`: extends the same parsing core with CTF-specific solvers (blind SQLi, webshell decryption, covert channels, USB HID keystrokes/mouse) and packages them into a ~1.3 MB portable single-file Windows desktop WebUI.

## Start Here

| Who you are | Recommended component | Next step |
| :--- | :--- | :--- |
| **EdgeAgentsTools platform / AI agent integrator** | `edgetools-pcap-rs` official reference engine | [Protocol contract & verified output](#official-reference-tool-edgetools-pcap-rs) |
| **CTF player / offline forensics user** | `edgetools-pcap-webui` desktop workbench | [Download v1.0.0 portable exe](#graphical-workbench-download--usage) |
| **CLI power user / batch solving scripts** | `edgetools-pcap-ctf-rs` dual-mode engine | [CTF CLI quick cheatsheet](#ctf-branch-tool-edgetools-pcap-ctf-rs) |
| **Developer / container builder / auditor** | Three standalone Rust crates + single-file UI | [Repository layout & build from source](#repository-layout--build-from-source) |

## Architecture & Comparison

```mermaid
flowchart LR
    Agent["EdgeAgentsTools Platform / AI Agent"] -->|"cli-json stdin / <= 16 KiB JSON"| Ref["edgetools-pcap-rs (Official Reference v0.1.0)"]
    Ref -->|"FROM scratch / read-only offline OCI"| OCI["OCI Sandbox"]

    User["CTF Player / Analyst"] -->|"Double-click launches browser"| WebUI["edgetools-pcap-webui (GUI Workbench v1.0.0)"]
    User -->|"CLI shortcuts"| CTF["edgetools-pcap-ctf-rs (CTF Branch v0.1.0)"]
    Agent -->|"cli-json stdin"| CTF
    WebUI -->|"In-process call"| CTF
    HTML["webui/index.html (embedded UI)"] --> WebUI
```

| Aspect | `edgetools-pcap-rs` | `edgetools-pcap-ctf-rs` | `edgetools-pcap-webui` |
| :--- | :--- | :--- | :--- |
| **Role** | Official EdgeAgentsTools reference tool | Dual-mode CTF branch engine | Graphical single-binary workbench for CTFers |
| **Version** | `0.1.0` | `0.1.0` | `1.0.0` |
| **Interface** | `cli-json` stdin/stdout only | `cli-json` stdin + colorized CLI | Local browser WebUI calling CTF engine in-process |
| **Scope** | PCAP/PCAPNG, TCP/UDP reassembly, HTTP/1.x, DNS, TLS ClientHello, ICMP, cleartext creds, magic-byte carving | Adds blind SQLi, webshell decryption, DNS/ICMP/header/timing covert channels, USB HID, and 4-layer auto-decode | Full CTF engine UI plus interactive canvas, stream highlighting, pinned evidence, decoder, and report export |
| **Runtime artifact** | Stateless `FROM scratch` OCI image | OCI image or native CLI binary | ~1.3 MB portable Windows `.exe` |
| **External crates** | 0 | 0 | 0 (links local `edgetools-pcap-ctf-rs` only) |
| **Manifest** | [tool-manifest.yaml](edgetools-pcap-rs/tool-manifest.yaml) | [tool-manifest.yaml](edgetools-pcap-ctf-rs/tool-manifest.yaml) | Desktop app (no container manifest) |

---

## Official Reference Tool: edgetools-pcap-rs

`edgetools-pcap-rs` is the official reference traffic-analysis implementation adapted for **[EdgeAgentsTools](https://edgetools.xyz)**, demonstrating how to wrap stateless security forensics into a zero-trust edge tool package. See also [edgetools-pcap-rs/README.md](edgetools-pcap-rs/README.md).

### Sandbox Contract

| Requirement | Implementation |
| :--- | :--- |
| **Protocol** | Single JSON request on `stdin`, single-line compact JSON envelope on `stdout` |
| **Output budget** | Hot `stdout` capped at 16,384 bytes; overflow is truncated and flagged via `budget.truncated` |
| **Determinism** | No timestamps, random IDs, or elapsed timings in `stdout`; identical input yields byte-identical output for caching |
| **Progress stream** | NDJSON lines on `stderr` using `percent` and `message` fields, never polluting `stdout` |
| **Exit codes** | `0` succeeded, `2` CLI flag error, `3` rejected request or validation failure with structured `error` object |
| **Input / output dirs** | Reads `EDGETOOLS_INPUT_DIR` (defaults to `/inputs`); writes flat safe filenames only under `/outputs` (max 8 per call) |
| **Container hardening** | `FROM scratch` static musl binary, non-root `65532:65532`, read-only rootfs, network disabled |
| **Resource limits** | 500 millicores CPU, 256 MB RAM, 30s timeout, 86,400s cache TTL, 64 MiB max file, 200,000 max packets |

### 5 Core Actions

| Action | Purpose | Key parameters & notes |
| :--- | :--- | :--- |
| `validate` | Preflight check | Checks format, truncation, and malformed packets without writing `/outputs`; alias `dryRun: true` |
| `triage` | One-shot overview | Default action; returns file hash, protocol counts, top conversations, HTTP/DNS/TLS summaries, credential and carve counts |
| `query` | Paginated facts | Select `kind` from `packets`, `conversations`, `dns`, `http`, `tls`, `icmp`, `credentials`, `strings`, `anomalies` |
| `stream` | Reassembled flow slice | Requires `stream_id` (e.g. `tcp:0`, `udp:1`); views `utf8`, `http`, `hex`, `raw_b64`; directions `both`, `c2s`, `s2c` |
| `extract` | File listing & carving | Writes flat files to `/outputs` only when `export: true` or `outputs` is provided; otherwise lists metadata only |

### Verified Example

Run `validate` and `triage` against a synthetic sample (on Windows PowerShell 5.1, prefer `cmd /c` or BOM-less pipes to avoid prepending a UTF-8 BOM to stdin):

```sh
EDGETOOLS_INPUT_DIR=./edgetools-pcap-ctf-rs/samples \
  sh -c 'echo '\''{"action":"validate","input_file":"01_http_gzip_chunked_upload.pcap"}'\'' | ./edgetools-pcap-rs/target/release/edgetools-pcap-rs'
```

`stderr` progress lines:

```json
{"type":"progress","stage":"input","percent":5,"elapsedMs":0,"message":"Resolving capture input path"}
{"type":"progress","stage":"parse","percent":25,"elapsedMs":0,"message":"Parsing PCAP/PCAPNG packets"}
{"type":"progress","stage":"done","percent":100,"elapsedMs":0,"message":"Validation finished"}
```

`stdout` response envelope (exit code `0`):

```json
{"schemaVersion":"1.0.0","tool":"edgetools-pcap-rs","version":"0.1.0","action":"validate","status":"succeeded","result":{"valid":true,"file":"01_http_gzip_chunked_upload.pcap","sizeBytes":925,"sha256":"sha256:6e4c7f4a603042a19f0425d7366b67c9b31e3a2bcb01579f72f9ecd15b063a1c","format":"pcap-le-us","linkTypes":[{"id":1,"name":"ETHERNET"}],"packetCount":4,"malformedPackets":0,"truncatedAtByte":null,"limitHit":false,"issueCount":0,"issues":[]},"artifacts":[],"budget":{"truncated":false,"bytes":513,"limit":16384}}
```

`action: "triage"` output (978 bytes):

```json
{"schemaVersion":"1.0.0","tool":"edgetools-pcap-rs","version":"0.1.0","action":"triage","status":"succeeded","result":{"file":{"name":"01_http_gzip_chunked_upload.pcap","sizeBytes":925,"sha256":"sha256:6e4c7f4a603042a19f0425d7366b67c9b31e3a2bcb01579f72f9ecd15b063a1c","format":"pcap-le-us","linkTypes":["ETHERNET"],"packetCount":4,"streamCount":1,"totalBytes":837,"captureSpanMs":20,"malformedPackets":0,"truncatedAtByte":null},"protocols":{"HTTP":1,"IPv4":4,"TCP":4},"topConversations":[{"streamId":"tcp:0","proto":"tcp","client":"10.0.0.1:41001","server":"10.0.0.2:80","packets":4,"bytes":621,"c2sBytes":478,"s2cBytes":143,"preview":"POST /upload HTTP/1.1..Host: ctf.local..Content-"}],"httpSummary":{"txnCount":1,"hosts":[{"host":"ctf.local","count":1}]},"dnsSummary":{"recordCount":0,"queries":[]},"tlsSummary":{"clientHelloCount":0,"samples":[]},"credentialCount":0,"extractableCount":2,"anomalies":[]},"artifacts":[],"budget":{"truncated":false,"bytes":978,"limit":16384}}
```

### Zero-Trust Docker Smoke Test

```sh
docker build -t edgetools-pcap-rs:0.1.0 ./edgetools-pcap-rs
echo '{"action":"validate"}' | \
  docker run --rm -i --read-only --network none --user 65532:65532 \
  -v "$PWD/path/to/inputs:/inputs:ro" \
  edgetools-pcap-rs:0.1.0
```

---

## CTF Branch Tool: edgetools-pcap-ctf-rs

`edgetools-pcap-ctf-rs` is the dual-mode CTF branch engine: with no CLI args or `--stdin`, it speaks EdgeAgentsTools `cli-json`; with a capture path or subcommand, it outputs a colorized rapid-triage report. See also [edgetools-pcap-ctf-rs/README.md](edgetools-pcap-ctf-rs/README.md).

- **HTTP & Deep Forensics**: gzip, deflate, chunked, multipart, and HTTP Range 206 reassembly; Apache Shiro decryption; Java `.class` and deserialization static inspection; anomalous header and hidden frame extraction.
- **CTF Hunting**: Boolean and time-based blind SQLi reconstruction, AntSword / Behinder / Godzilla webshell detection and decryption, and custom flag prefixes.
- **Covert Channels**: DNS subdomain exfiltration, ICMP payload/length/TTL anomalies, TTL 2-bit channels, port knocking, bimodal timing channels, and 4-layer auto-decode chains.
- **Peripherals & Carving**: USB HID keyboard replay, mouse trajectory SVG/CSV export, FTP PASV / SMTP MIME / Telnet / IRC extraction, and magic-byte file carving.

### Quick CLI Cheatsheet

```powershell
$bin = ".\edgetools-pcap-ctf-rs\target\release\edgetools-pcap-ctf-rs.exe"
& $bin samples\01_http_gzip_chunked_upload.pcap              # Instant triage & flag hits
& $bin all samples\01_http_gzip_chunked_upload.pcap -o out   # Full scan + export + report.json
& $bin webshell samples\06_webshell_godzilla.pcap --key godzilla_key
& $bin dns samples\07_dns_exfil_hex.pcapng
& $bin mouse samples\10_usb_mouse_linux_usbmon.pcap -o out
```

Shortcut commands: `flags`, `creds`, `uploads`, `sqli`, `webshell`, `dns`, `icmp`, `timing`, `usb`, `mouse`, `http`, `ftp`. In `cli-json` mode, it exposes 5 actions: `triage`, `hunt`, `decode`, `stream`, `carve`.

---

## Graphical Workbench Download & Usage

`edgetools-pcap-webui` bundles `edgetools-pcap-ctf-rs` and the single-file UI `webui/index.html` into a standalone Windows executable — no Node.js or Python required.

![EdgeTools PCAP Graphical Workbench Preview](assets/workbench-preview.png)

> Screenshot of the `edgetools-pcap-webui` dark packet view, featuring protocol filtering, keyboard-first navigation across forensic views, and manual HiDPI scaling in the status bar.

1. Download `edgetools-pcap-workbench-v1.0.0-windows-x86_64.exe` (~1.27 MiB / 1,331,200 bytes) from [Releases v1.0.0](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0) and optionally verify against `SHA256SUMS.txt`.
2. Double-click to launch. It automatically binds to a free port on `127.0.0.1` (preferring `18765`, falling back cleanly if busy or reserved by Hyper-V) and opens your browser.
3. Drop in any `.pcap`, `.pcapng`, or `.cap` file (up to 64 MB). Closing the console window or pressing `Ctrl+C` stops the server and cleans up temporary files.

### Workbench Highlights

| Module | Capabilities |
| :--- | :--- |
| **Triage & Deep Forensics** | Summarizes flag hits, Shiro keys, alerts, and attack chains; clicking findings or pinned items jumps straight to the packet |
| **Streams & Packets** | Color-coded `C→S` / `S→C` views, UTF-8 / HTTP / Hex / B64 modes, inline highlights, auto-extraction, and multi-field filtering |
| **CTF Specialized Views** | Dedicated views for blind SQLi, webshells, and DNS/ICMP/header/timing covert channels, plus sandboxed HTML preview |
| **USB HID Canvas** | Keyboard replay (Shift / Caps / Backspace) and interactive dark mouse trajectory canvas with playback, zoom, pan, axis flip/swap, and SVG/CSV export |
| **Offline Decoder & Report** | URL, Base64, Base64URL, Base32, Hex, Binary, ROT13, Caesar, XOR, JWT, Shiro, Java `.class`, Gzip, and Deflate, plus pinned notes and Markdown export |
| **HiDPI Scaling** | Fluid `rem` scaling tuned for 1080p / 2K / 4K displays, with manual zoom controls and reset shortcuts in the status bar |

### CLI Flags

```text
edgetools-pcap-webui.exe [options]
  --port <port>          Preferred listening port (auto-switches if unavailable, default 18765)
  --no-open              Do not open a browser window automatically (headless/test mode)
  --dev-html <path>      Dev mode: reload index.html from disk on every request
  --samples-dir <dir>    Optional: load a directory of dev test samples
  -V, --version          Print version
  -h, --help             Print help
```

<details>
<summary><b>Keyboard Shortcuts (click to expand)</b></summary>

| Scope | Shortcut | Action |
| :--- | :--- | :--- |
| Global | `O` / `Ctrl+O` | Open file drawer / choose local capture file |
| Global | `B` / `[` | Toggle left navigation sidebar |
| Global | `Ctrl+K` / `/` | Open command palette & global search |
| Global | `Ctrl+Enter` / `Ctrl+E` | Re-run analysis / export Markdown report |
| Global | `Alt+=` / `Alt+-` / `Alt+0` | Zoom in / zoom out / reset auto scale |
| Global | `?` / `Esc` | Shortcut cheatsheet / close dialog or blur |
| Views | `1`–`9` / `0` / `-` / `=` | Jump directly across views (`Alt+←/→` cycles) |
| List | `J` / `K` / `↑` / `↓` | Move selection in current list |
| Common | `P` / `C` | Pin current finding / copy first Flag or Shiro Key |
| Decoder | `Ctrl+Enter` | Run automatic multi-layer decode inside input |

</details>

---

## Capability Boundaries & Security

- **No TLS decryption**: analyzes cleartext or statically recoverable payloads only; for TLS it extracts ClientHello SNI, ALPN, and JA3 fingerprints.
- **Input limits**: defaults to 64 MiB max file size and 200,000 max parsed packets.
- **Local isolation & health**: listens on `127.0.0.1` only; temp files live under `%TEMP%\edgetools-pcap-webui\run_<pid>` with automatic cleanup on exit and stale-run reaping on startup; top-level crashes write `last_error.log` and display a Windows dialog; UI polls `/api/health`; server validates `Host` and mutating-request `Origin` against CSRF / DNS rebinding; HTML previews run inside an empty-attribute `<iframe sandbox="">`.
- **Published Release scope**: GitHub Releases provide the Windows `x86_64` single-file workbench and checksums; build Linux containers and native CLI binaries from source.

---

## Repository Layout & Build from Source

| Path | Description |
| :--- | :--- |
| `edgetools-pcap-rs/` | Official EdgeAgentsTools reference engine with `tool-manifest.yaml` and `Dockerfile` |
| `edgetools-pcap-ctf-rs/` | Dual-mode CTF branch engine with `tool-manifest.yaml`, `Dockerfile`, and synthetic sample generator |
| `edgetools-pcap-webui/` | Portable single-binary desktop workbench (Release entry point) |
| `webui/` | Single-file frontend `webui/index.html` and hot-reload dev bridge `webui/server.mjs` |
| `DESIGN.md` | UI typography, color tokens, and layout specification — see [DESIGN.md](DESIGN.md) |
| `llfx.bat` | One-click Windows launcher for frontend dev mode |

<details>
<summary><b>Build, Test & Synthetic Samples (click to expand)</b></summary>

### Build & Test

```powershell
# Build release binaries for all three crates
cargo build --release --manifest-path edgetools-pcap-rs/Cargo.toml
cargo build --release --manifest-path edgetools-pcap-ctf-rs/Cargo.toml
cargo build --release --manifest-path edgetools-pcap-webui/Cargo.toml

# Run all tests
cargo test --manifest-path edgetools-pcap-rs/Cargo.toml
cargo test --manifest-path edgetools-pcap-ctf-rs/Cargo.toml
cargo test --manifest-path edgetools-pcap-webui/Cargo.toml
```

### Frontend Dev Mode

Double-click `llfx.bat` or run `node webui/server.mjs` to start the local live-reload dev server.

### Synthetic Test Samples

The 12 capture files in `edgetools-pcap-ctf-rs/samples/` are synthetically generated by `examples/gen_ctf_samples.rs` strictly for `cargo test` regression checks. **Neither the Release `.exe` nor the Docker images bundle any samples.**

</details>

---

## License & Copyright

Copyright (C) 2026 jwawawawwa

This project is released under the **PolyForm Noncommercial License 1.0.0** plus **Supplementary Share-Alike Terms**. See [LICENSE](LICENSE) for the governing English legal text.

- **Noncommercial use**: free for personal study, research, CTF competitions, and noncommercial organizations.
- **Share-Alike required**: any modified or derivative work distributed or made available to others must preserve attribution, publish complete corresponding source code at no charge, and remain under this license and its supplementary terms.
- **No commercial use**: selling, paid bundling, course-bundle redistribution, commercial product integration, or for-profit services require prior written permission.
- **Commercial licensing**: contact jwawawawwa via [GitHub Issues](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/issues).

## Disclaimer

Intended strictly for authorized network forensics, CTF competitions, education, and personal study. Users are responsible for complying with applicable laws; the author assumes no liability for misuse or any direct or indirect damages.
