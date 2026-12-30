# EdgeAgentsTools PCAP / PCAPNG 流量分析套件

**简体中文** | [English](README.en.md)

[![Release](https://img.shields.io/badge/release-v1.0.0-2f81f7)](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0)
[![Platform](https://img.shields.io/badge/platform-Windows%20x86__64%20%7C%20OCI-444c56)](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0)
[![Rust](https://img.shields.io/badge/built%20with-Pure%20Rust-dea584)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/external%20deps-0-3fb950)](edgetools-pcap-rs/Cargo.toml)
[![EdgeAgentsTools](https://img.shields.io/badge/EdgeAgentsTools-edgetools.xyz-8957e5)](https://edgetools.xyz)
[![License](https://img.shields.io/badge/license-Noncommercial%20%2B%20Share--Alike-d29922)](LICENSE)

本仓库包含两部分相互关联的组件，全部使用 **纯 Rust 编写、零外部依赖、支持完全离线运行**：

1. **[EdgeAgentsTools](https://edgetools.xyz) 官方参考流量分析工具** — `edgetools-pcap-rs`：面向 AI Agent 与零信任边缘沙箱的参考实现，严格遵循 [EdgeAgentsTools](https://edgetools.xyz) 的 `cli-json` 标准输入协议、16 KiB 确定性 JSON 输出预算、只读断网容器约束与结构化退出码规范。
2. **面向 CTF 竞赛与个人取证的分支工具** — `edgetools-pcap-ctf-rs` 与 `edgetools-pcap-webui`：在同源解析内核基础上额外扩展了盲注还原、Webshell 解密、隐蔽通道检测与 USB 键鼠取证等 CTF 专项能力，并封装了约 1.3 MB 的 Windows 单文件图形化工作台，双击即可使用。

## 快速分流：从这里开始

| 你是谁 | 推荐使用 | 下一步入口 |
| :--- | :--- | :--- |
| **EdgeAgentsTools 平台 / AI Agent 接入方** | `edgetools-pcap-rs` 官方参考引擎 | [查看协议契约与真实示例](#官方参考工具-edgetools-pcap-rs) |
| **CTF 选手 / 个人离线取证用户** | `edgetools-pcap-webui` 图形工作台 | [下载 v1.0.0 便携版](#图形化工作台下载与使用) |
| **命令行重度用户 / 批量脚本解题** | `edgetools-pcap-ctf-rs` 双模引擎 | [查看 CTF CLI 快捷用法](#ctf-分支工具-edgetools-pcap-ctf-rs) |
| **开发者 / 容器部署 / 源码审计** | 三个独立 Rust crate 与单文件前端 | [查看仓库结构与构建测试](#仓库结构与源码构建) |

## 架构关系与三形态对比

```mermaid
flowchart LR
    Agent["EdgeAgentsTools 平台 / AI Agent"] -->|"cli-json stdin / <= 16 KiB JSON"| Ref["edgetools-pcap-rs (官方参考引擎 v0.1.0)"]
    Ref -->|"FROM scratch / 只读断网容器"| OCI["OCI 沙箱运行"]

    User["CTF 选手 / 安全研判人员"] -->|"双击打开浏览器"| WebUI["edgetools-pcap-webui (图形工作台 v1.0.0)"]
    User -->|"CLI 快捷子命令"| CTF["edgetools-pcap-ctf-rs (CTF 分支引擎 v0.1.0)"]
    Agent -->|"cli-json stdin"| CTF
    WebUI -->|"进程内直调"| CTF
    HTML["webui/index.html (嵌入单文件界面)"] --> WebUI
```

| 维度 | `edgetools-pcap-rs` | `edgetools-pcap-ctf-rs` | `edgetools-pcap-webui` |
| :--- | :--- | :--- | :--- |
| **项目定位** | EdgeAgentsTools 官方参考工具 | CTF 专项双模分支引擎 | 面向 CTFer 的图形化单文件工作台 |
| **当前版本** | `0.1.0` | `0.1.0` | `1.0.0` |
| **交互模式** | 仅 `cli-json` 标准输入输出 | `cli-json` 标准输入 + 彩色 CLI | 本地浏览器 WebUI，进程内直调 CTF 引擎 |
| **协议与取证范围** | PCAP/PCAPNG、TCP/UDP 重组、HTTP/1.x、DNS、TLS ClientHello、ICMP、明文凭据、魔数文件提取 | 在核心解析基础上新增盲注、Webshell、DNS/ICMP/头字段/时序隐蔽通道、USB 键鼠、4 层自动解码链 | 完整暴露 CTF 分支能力，并增加交互画布、流内高亮、线索钉选、离线解码器与报告导出 |
| **默认运行形态** | 无状态 `FROM scratch` OCI 镜像 | OCI 镜像或本地命令行可执行文件 | 约 1.3 MB Windows 单文件 `.exe` |
| **外部依赖** | 0 个 | 0 个 | 0 个，仅本地引用 `edgetools-pcap-ctf-rs` |
| **工具清单** | [tool-manifest.yaml](edgetools-pcap-rs/tool-manifest.yaml) | [tool-manifest.yaml](edgetools-pcap-ctf-rs/tool-manifest.yaml) | 桌面端入口，不走容器清单 |

---

## 官方参考工具 edgetools-pcap-rs

`edgetools-pcap-rs` 是为 **[EdgeAgentsTools](https://edgetools.xyz)** 平台适配编写的参考流量分析工具，展示如何将无状态安全分析能力封装成符合平台零信任规范的边缘工具包。更多子目录细节见 [edgetools-pcap-rs/README.md](edgetools-pcap-rs/README.md)。

### 核心契约与沙箱规范

| 契约项 | 实现细节 |
| :--- | :--- |
| **调用协议** | 通过 `stdin` 传入单条 JSON 请求，向 `stdout` 输出单行紧凑 JSON 响应 |
| **输出预算** | `stdout` 热数据严格不超过 16,384 字节；超限时自动截断并标记 `budget.truncated` |
| **确定性保证** | 响应 JSON 不含时间戳、随机 ID 或耗时字段，相同输入生成字节级一致输出，便于平台缓存复用 |
| **进度上报** | 向 `stderr` 输出 NDJSON 进度行，使用 `percent` 与 `message` 字段，绝不污染 `stdout` |
| **退出码** | `0` 成功，`2` 命令行参数错误，`3` 请求非法或校验拒绝并附结构化 `error` 对象 |
| **输入输出目录** | 读取 `EDGETOOLS_INPUT_DIR` 环境变量，默认 `/inputs`；产物仅以扁平安全文件名写入 `/outputs`，单次最多 8 个 |
| **容器权限** | `FROM scratch` 静态 musl 镜像、非 root 用户 `65532:65532`、只读根文件系统、完全断网 |
| **默认资源限额** | CPU 500 millicores、内存 256 MB、超时 30 秒、缓存 TTL 86,400 秒、单文件上限 64 MiB、最大 200,000 包 |

### 5 个核心 Action

| Action | 作用 | 关键参数与说明 |
| :--- | :--- | :--- |
| `validate` | 免费预检 | 校验抓包格式、截断与畸形包，不写 `/outputs`；支持别名 `dryRun: true` |
| `triage` | 一次调用总览 | 默认入口，返回文件哈希、协议分布、Top 会话、HTTP/DNS/TLS 摘要、凭据数与可提取对象数 |
| `query` | 分页事实查询 | 通过 `kind` 选择 `packets`、`conversations`、`dns`、`http`、`tls`、`icmp`、`credentials`、`strings`、`anomalies` |
| `stream` | 重组会话切片 | 传入 `stream_id`，如 `tcp:0`、`udp:1`；支持 `utf8`、`http`、`hex`、`raw_b64` 视图及 `both`、`c2s`、`s2c` 方向 |
| `extract` | 文件识别与导出 | 仅在 `export: true` 或提供 `outputs` 列表时向 `/outputs` 写出扁平文件，否则仅返回清单 |

### 真实运行示例

在合成样本目录运行预检与总览；在 Windows 下请避开 PowerShell 5.1 管道自动附带的 UTF-8 BOM，改用 `cmd /c` 或无 BOM 管道：

```sh
EDGETOOLS_INPUT_DIR=./edgetools-pcap-ctf-rs/samples \
  sh -c 'echo '\''{"action":"validate","input_file":"01_http_gzip_chunked_upload.pcap"}'\'' | ./edgetools-pcap-rs/target/release/edgetools-pcap-rs'
```

`stderr` 进度流输出：

```json
{"type":"progress","stage":"input","percent":5,"elapsedMs":0,"message":"Resolving capture input path"}
{"type":"progress","stage":"parse","percent":25,"elapsedMs":0,"message":"Parsing PCAP/PCAPNG packets"}
{"type":"progress","stage":"done","percent":100,"elapsedMs":0,"message":"Validation finished"}
```

`stdout` 响应信封与退出码 `0`：

```json
{"schemaVersion":"1.0.0","tool":"edgetools-pcap-rs","version":"0.1.0","action":"validate","status":"succeeded","result":{"valid":true,"file":"01_http_gzip_chunked_upload.pcap","sizeBytes":925,"sha256":"sha256:6e4c7f4a603042a19f0425d7366b67c9b31e3a2bcb01579f72f9ecd15b063a1c","format":"pcap-le-us","linkTypes":[{"id":1,"name":"ETHERNET"}],"packetCount":4,"malformedPackets":0,"truncatedAtByte":null,"limitHit":false,"issueCount":0,"issues":[]},"artifacts":[],"budget":{"truncated":false,"bytes":513,"limit":16384}}
```

`action: "triage"` 返回示例，体积 978 字节：

```json
{"schemaVersion":"1.0.0","tool":"edgetools-pcap-rs","version":"0.1.0","action":"triage","status":"succeeded","result":{"file":{"name":"01_http_gzip_chunked_upload.pcap","sizeBytes":925,"sha256":"sha256:6e4c7f4a603042a19f0425d7366b67c9b31e3a2bcb01579f72f9ecd15b063a1c","format":"pcap-le-us","linkTypes":["ETHERNET"],"packetCount":4,"streamCount":1,"totalBytes":837,"captureSpanMs":20,"malformedPackets":0,"truncatedAtByte":null},"protocols":{"HTTP":1,"IPv4":4,"TCP":4},"topConversations":[{"streamId":"tcp:0","proto":"tcp","client":"10.0.0.1:41001","server":"10.0.0.2:80","packets":4,"bytes":621,"c2sBytes":478,"s2cBytes":143,"preview":"POST /upload HTTP/1.1..Host: ctf.local..Content-"}],"httpSummary":{"txnCount":1,"hosts":[{"host":"ctf.local","count":1}]},"dnsSummary":{"recordCount":0,"queries":[]},"tlsSummary":{"clientHelloCount":0,"samples":[]},"credentialCount":0,"extractableCount":2,"anomalies":[]},"artifacts":[],"budget":{"truncated":false,"bytes":978,"limit":16384}}
```

### Docker 零信任验证

```sh
docker build -t edgetools-pcap-rs:0.1.0 ./edgetools-pcap-rs
echo '{"action":"validate"}' | \
  docker run --rm -i --read-only --network none --user 65532:65532 \
  -v "$PWD/path/to/inputs:/inputs:ro" \
  edgetools-pcap-rs:0.1.0
```

---

## CTF 分支工具 edgetools-pcap-ctf-rs

`edgetools-pcap-ctf-rs` 是面向 CTF 解题场景额外提供的双模分支引擎：无参数或传入 `--stdin` 时兼容 EdgeAgentsTools `cli-json` 协议，直接传入抓包文件路径或子命令时切换为人类友好的彩色速通报告模式。更多细节见 [edgetools-pcap-ctf-rs/README.md](edgetools-pcap-ctf-rs/README.md)。

- **HTTP 与深度取证**：gzip / deflate / chunked / multipart / Range 206 重组、Apache Shiro 解密、Java `.class` 与反序列化静态分析、异常请求头与隐藏响应帧提取。
- **CTF 专项狩猎**：布尔与时间盲注还原、蚁剑 / 冰蝎 / 哥斯拉 Webshell 检测与解密、自定义 Flag 前缀匹配。
- **隐蔽通道检测**：DNS 子域外带拼接、ICMP 负载与长度及 TTL 异常、TTL 2-bit、端口敲门、双峰时间隐蔽与 4 层自动解码链。
- **外设与文件还原**：USB HID 键盘击键重放、鼠标轨迹 SVG 与 CSV 导出、FTP PASV / SMTP MIME / Telnet / IRC 抽取以及魔数文件雕刻。

### 常用 CLI 速通命令

```powershell
$bin = ".\edgetools-pcap-ctf-rs\target\release\edgetools-pcap-ctf-rs.exe"
& $bin samples\01_http_gzip_chunked_upload.pcap              # 一键速览与 Flag 命中
& $bin all samples\01_http_gzip_chunked_upload.pcap -o out   # 全量分析并导出产物与 report.json
& $bin webshell samples\06_webshell_godzilla.pcap --key godzilla_key
& $bin dns samples\07_dns_exfil_hex.pcapng
& $bin mouse samples\10_usb_mouse_linux_usbmon.pcap -o out
```

完整快捷子命令包括：`flags`、`creds`、`uploads`、`sqli`、`webshell`、`dns`、`icmp`、`timing`、`usb`、`mouse`、`http`、`ftp`。在 `cli-json` 模式下提供 5 个 Action：`triage`、`hunt`、`decode`、`stream`、`carve`。

---

## 图形化工作台下载与使用

`edgetools-pcap-webui` 将 `edgetools-pcap-ctf-rs` 与单文件前端界面 `webui/index.html` 编译为一个独立 Windows 可执行文件，无需安装 Node.js 或 Python，开箱即用。

![EdgeTools 流量分析图形化工作台预览](assets/workbench-preview.png)

> 上图为 `edgetools-pcap-webui` 暗色数据包视图实拍，支持按协议过滤、快捷键直达各专项视图及底部手动缩放。

1. 前往 [Releases v1.0.0](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/releases/tag/v1.0.0) 下载 `edgetools-pcap-workbench-v1.0.0-windows-x86_64.exe`，体积约 1.27 MiB / 1,331,200 字节；可对照同页 `SHA256SUMS.txt` 校验完整性。
2. 双击运行，程序自动挑选 `127.0.0.1` 上可用端口并打开浏览器。默认优先 `18765`，被占用或落入 Hyper-V 保留段时自动切换空闲端口。
3. 拖入 `.pcap`、`.pcapng` 或 `.cap` 文件即可完成全量分析，单文件上限 64 MB；关闭控制台窗口或按 `Ctrl+C` 即停止服务并清理临时文件。

### 工作台亮点

| 模块 | 能力 |
| :--- | :--- |
| **速览与深度取证** | 自动汇总 Flag 命中、Shiro Key、高危告警与关键攻击链，点击线索或钉选项可直接跳转对应数据包 |
| **会话流与数据包** | `C→S` 与 `S→C` 分色展示，支持 UTF-8 / HTTP / Hex / B64 四视图、流内高亮、自动提取与多维筛选 |
| **CTF 专项视图** | 覆盖盲注、Webshell、DNS / ICMP / 头字段 / 时序隐蔽通道，内置沙箱 HTML 预览 |
| **USB 键鼠画布** | 键盘重放支持 Shift / Caps / 退格；交互式暗色鼠标轨迹画布支持回放、缩放、平移、翻转与交换轴及 SVG / CSV 导出 |
| **离线解码与报告** | 支持 URL、Base64、Base64URL、Base32、Hex、Binary、ROT13、凯撒、XOR、JWT、Shiro、Java `.class`、Gzip、Deflate，支持钉选笔记与 Markdown 报告导出 |
| **高分屏自适应** | 采用流体 `rem` 比例适配 1080p / 2K / 4K 屏幕，底栏支持手动缩放与快捷键恢复 |

### 命令行参数

```text
edgetools-pcap-webui.exe [选项]
  --port <端口>          指定首选监听端口（不可用时自动切换空闲端口，默认 18765）
  --no-open              启动后不自动打开浏览器（无头/测试模式）
  --dev-html <路径>      开发模式：每次请求从磁盘读取 index.html
  --samples-dir <目录>   可选：加载开发自测样本目录
  -V, --version          显示版本号
  -h, --help             显示帮助
```

<details>
<summary><b>常用快捷键（点击展开）</b></summary>

| 范围 | 快捷键 | 行为 |
| :--- | :--- | :--- |
| 全局 | `O` / `Ctrl+O` | 打开文件抽屉 / 选择本地抓包文件 |
| 全局 | `B` / `[` | 折叠或展开左侧导航栏 |
| 全局 | `Ctrl+K` / `/` | 打开命令面板与全局检索 |
| 全局 | `Ctrl+Enter` / `Ctrl+E` | 重跑分析 / 导出 Markdown 报告 |
| 全局 | `Alt+=` / `Alt+-` / `Alt+0` | 界面放大 / 缩小 / 恢复自动比例 |
| 全局 | `?` / `Esc` | 快捷键速查 / 关闭弹窗或失焦 |
| 视图 | `1`–`9` / `0` / `-` / `=` | 直达速览至解码器，`Alt+←/→` 循环切换 |
| 研判 | `J` / `K` / `↑` / `↓` | 当前列表上下切换 |
| 通用 | `P` / `C` | 钉选当前线索 / 复制首个 Flag 或 Shiro Key |
| 解码器 | `Ctrl+Enter` | 在输入框内执行自动多层解码 |

</details>

---

## 能力边界与安全设计

- **不支持 TLS 解密**：仅解析明文或可静态还原的载荷，对于 TLS 流量仅提取 ClientHello 的 SNI、ALPN 与 JA3 指纹。
- **体积与包数上限**：默认单文件上限 64 MiB，单次解析上限 200,000 包。
- **本地隔离与健康机制**：WebUI 仅监听 `127.0.0.1`；会话临时文件存放于 `%TEMP%\edgetools-pcap-webui\run_<pid>`，退出自动清理且启动时回收旧残留；顶层异常写入 `last_error.log` 并在双击启动失败时弹出系统提示窗；前端定时探测 `/api/health` 感知断连，服务端校验 `Host` 与写请求 `Origin` 防御 CSRF 与 DNS Rebinding；HTML 预览隔离在空属性 `<iframe sandbox="">` 中。
- **当前 Release 产物范围**：GitHub Release 仅发布 Windows `x86_64` 单文件工作台与校验和文件；Linux 容器与 macOS / Linux CLI 可从源码自行构建。

---

## 仓库结构与源码构建

| 目录 / 文件 | 说明 |
| :--- | :--- |
| `edgetools-pcap-rs/` | EdgeAgentsTools 官方参考流量分析引擎，含 `tool-manifest.yaml` 与 `Dockerfile` |
| `edgetools-pcap-ctf-rs/` | CTF 全功能双模分支引擎，含 `tool-manifest.yaml`、`Dockerfile` 与合成测试样本生成器 |
| `edgetools-pcap-webui/` | 便携单文件桌面工作台，嵌入前端并进程内直调 CTF 引擎，为 Release 产物入口 |
| `webui/` | 单文件前端界面 `webui/index.html` 与开发期热更新桥接脚本 `webui/server.mjs` |
| `DESIGN.md` | 界面排版、色彩体系与交互规范文档，详见 [DESIGN.md](DESIGN.md) |
| `llfx.bat` | Windows 一键启动前端开发调试服务脚本 |

<details>
<summary><b>本地构建、测试与样本说明（点击展开）</b></summary>

### 构建与测试

```powershell
# 构建三个 crate 的 Release 产物
cargo build --release --manifest-path edgetools-pcap-rs/Cargo.toml
cargo build --release --manifest-path edgetools-pcap-ctf-rs/Cargo.toml
cargo build --release --manifest-path edgetools-pcap-webui/Cargo.toml

# 运行全部单元测试与集成测试
cargo test --manifest-path edgetools-pcap-rs/Cargo.toml
cargo test --manifest-path edgetools-pcap-ctf-rs/Cargo.toml
cargo test --manifest-path edgetools-pcap-webui/Cargo.toml
```

### 前端开发调试

双击根目录下的 `llfx.bat`，或运行 `node webui/server.mjs`，即可开启支持界面实时刷新的本地开发服务。

### 关于合成测试样本

`edgetools-pcap-ctf-rs/samples/` 目录下的 12 个抓包文件由 `examples/gen_ctf_samples.rs` 在本地合成，仅用于 `cargo test` 与功能回归验证。**Release 便携 `.exe` 与 Docker 镜像均不包含任何样本文件。**

</details>

---

## 使用许可与版权

Copyright (C) 2026 jwawawawwa

本项目采用 **PolyForm Noncommercial License 1.0.0** 附加 **二开必须开源（Share-Alike）补充条款** 发布，完整英文法律文本见 [LICENSE](LICENSE)。

- **非商业使用**：允许个人学习、研究、CTF 竞赛及非商业组织免费使用。
- **二开必须开源**：任何修改或衍生版本若对外分发、公开或提供给他人使用，须保留版权署名、免费公开完整对应源码，并继续沿用本协议及补充条款。
- **禁止商用**：未经作者书面授权，不得用于售卖、付费打包、培训课程绑定分发、商业产品集成或营利性服务。
- **商业授权**：如需商业使用或单独协议授权，请通过 [GitHub Issues](https://github.com/jwawawawwa/EdgeAgentsTools-Pcap/issues) 联系作者 jwawawawwa。

## 免责声明

本工具仅限授权范围内的网络取证、CTF 竞赛、教学研究与个人学习使用。使用者须遵守所在地法律法规，作者不对任何滥用行为或因使用本工具导致的直接或间接损失承担责任。
