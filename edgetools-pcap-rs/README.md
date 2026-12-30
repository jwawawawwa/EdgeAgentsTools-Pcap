# edgetools-pcap-rs

[仓库中文首页](../README.md) | [Repository English README](../README.en.md)

**[EdgeAgentsTools](https://edgetools.xyz)** 官方参考流量分析引擎：零外部依赖、纯 Rust、仅 `cli-json` 标准输入输出、单行紧凑确定性 JSON（`<= 16 KiB`）、`FROM scratch` 非 root 只读断网 OCI 镜像。完整协议契约与真实输出示例见 [主 README](../README.md#官方参考工具-edgetools-pcap-rs)。

## Actions (5)
- `validate` (`dryRun: true` alias): preflight header/packet integrity check without writing `/outputs`.
- `triage` (default): one-shot overview (`file`, `protocols`, `topConversations`, `httpSummary`, `dnsSummary`, `tlsSummary`, `anomalies`, `extractableCount`).
- `query`: paginated filtered facts by `kind` (`packets`, `conversations`, `dns`, `http`, `tls`, `icmp`, `credentials`, `strings`, `anomalies`).
- `stream`: reassembled TCP/UDP flow slice (`view`: `utf8`, `http`, `hex`, `raw_b64`; `direction`: `both`, `c2s`, `s2c`).
- `extract`: list or export embedded/HTTP-uploaded files (flat safe filenames, max 8 per call).

## Local Usage
```sh
echo '{"action":"triage","input_file":"sample.pcap"}' | ./target/release/edgetools-pcap-rs
```

*(On Windows PowerShell 5.1, use `cmd /c` or a BOM-less pipe so stdin does not start with a UTF-8 BOM.)*

## Build & Zero-Trust Docker Smoke
```sh
docker build -t edgetools-pcap-rs:0.1.0 .
echo '{"action":"validate"}' | docker run --rm -i --read-only --network none --user 65532:65532 -v "$PWD:/inputs:ro" edgetools-pcap-rs:0.1.0
```

## License
Copyright (C) 2026 jwawawawwa — `PolyForm Noncommercial 1.0.0` + Supplementary Share-Alike Terms ([../LICENSE](../LICENSE)).
