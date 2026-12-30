# Design: EdgeTools 流量分析工作台

本项目已锁定的界面设计系统（Single Source of Truth 对应 [webui/index.html](webui/index.html)）。后续新建页面、重构或由 AI 接手迭代时，优先遵循本规范，避免回退到花哨光晕、嵌套卡片或无标签胶囊。

## 1. System
- **Genre**: `modern-minimal`
- **Shape**: `app screen`（克制的 VS Code / Chrome DevTools 中性石墨暗色工程工作台）
- **Theme**: `custom-graphite`（中性石墨层阶 + 语义数据色，零霓虹、零背景网格/径向光晕）
- **Typography**: 无衬线 UI 字体 + 等宽数据字体，流体根字号 `clamp(16px, calc(12.6px + 0.28vw), 24px)`（支持手动倍率覆盖），全量 `rem` 字阶与 `tabular-nums`
- **Motion**: 克制状态切换，零编排动画；禁止 `transition: all` 和宽高/位置动画；全局支持 `prefers-reduced-motion: reduce`
- **Hallmark Stamp**（保持在 `<style>` 第 1–2 行）:
  ```css
  /* Hallmark · shape: app screen · genre: modern-minimal · theme: custom-graphite · states: 8 · contrast: pass · v2.0.0 */
  /* Critique: Restrained VS Code / DevTools graphite workbench — zero glows, zero nested cards, flat hairline hierarchy, tabular metrics, strict HTML sandbox preview. */
  ```

## 2. Design Tokens (`:root`)
所有颜色、字体、圆角与间距必须通过 `:root` Token 引用；CSS、内联样式与 JS Canvas（通过 `getCssToken()`）均不得写硬编码色值或 `font-family`。

```css
:root {
  /* 中性石墨层级（从深到浅） */
  --bg-void: #141417;
  --bg-base: #18181b;
  --bg-surface: #1e1e22;
  --bg-elevated: #252529;
  --bg-hover: #2c2c32;
  --border: #2e2e35;
  --border-strong: #43434d;

  /* 文本层级（WCAG AA >= 4.5:1） */
  --ink: #e4e4e7;
  --ink-2: #a1a1aa;
  --ink-3: #8c8c98; /* base 5.33:1 · surface 5.00:1 · elevated 4.60:1 */

  /* 语义数据色（仅用于数据、方向、告警与选中态） */
  --accent: #4ea1f3;  --accent-soft: rgba(78, 161, 243, 0.12);  --accent-border: rgba(78, 161, 243, 0.36);
  --danger: #e56b6f;  --danger-soft: rgba(229, 107, 111, 0.12); --danger-border: rgba(229, 107, 111, 0.36);
  --success: #4ec98f; --success-soft: rgba(78, 201, 143, 0.12); --success-border: rgba(78, 201, 143, 0.36);
  --warn: #e5b567;    --warn-soft: rgba(229, 181, 103, 0.12);   --warn-border: rgba(229, 181, 103, 0.36);
  --byte: #a992f5;    --byte-soft: rgba(169, 146, 245, 0.12);   --byte-border: rgba(169, 146, 245, 0.36);

  /* 业务语义别名 */
  --c2s: var(--accent);
  --s2c: var(--danger);
  --flag: var(--success);

  /* 特殊表面与效果 */
  --preview-light-bg: #fafafb;
  --preview-light-ink: #18181b;
  --img-outline: oklch(1 0 0 / 0.1);
  --overlay-scrim: rgba(9, 9, 11, 0.68);
  --highlight-bg: rgba(229, 181, 103, 0.28);
  --shadow-float: 0 12px 32px rgba(0, 0, 0, 0.48), 0 2px 6px rgba(0, 0, 0, 0.32);

  /* 字体 */
  --font-ui: 'Segoe UI Variable', 'Segoe UI', 'PingFang SC', 'Microsoft YaHei UI', system-ui, sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Code', 'Fira Code', Consolas, ui-monospace, monospace;

  /* 字阶（流体 root 驱动，偏紧凑清晰档） */
  --text-2xs: 0.72rem;     /* 11.5px @16px — 键帽/徽标/状态栏缩放按钮 */
  --text-xs: 0.78125rem;   /* 12.5px @16px — 紧凑按钮/次要标签/辅助信息 */
  --text-sm: 0.84375rem;   /* 13.5px @16px — 表格/代码框/输入框/钉选卡/顶栏读数 */
  --text-base: 0.9375rem;  /* 15px @16px */
  --text-md: 1rem;         /* 16px @16px */
  --text-lg: 1.125rem;     /* 18px @16px */

  /* 布局尺寸、圆角与间距（全量 rem，随 1080p / 2K / 4K 等比缩放） */
  --topbar-h: 2.75rem;
  --statusbar-h: 1.625rem;
  --sidenav-w: 11.5rem;
  --sidenav-collapsed-w: 3rem;
  --drawer-w: 22rem;
  --radius-sm: 0.25rem;
  --radius-md: 0.375rem;
  --radius-lg: 0.5rem;
  --space-1: 0.25rem;
  --space-2: 0.5rem;
  --space-3: 0.75rem;
  --space-4: 1rem;
  --space-5: 1.25rem;
  --space-6: 1.5rem;
}
```

## 3. Shell & Layout
外层容器锁定视口：`html, body { width: 100%; height: 100dvh; overflow-x: clip; overflow-y: clip; }`（禁用 `100vw` 和外层滚动条，滚动发生在具体工作区内部并带 `overscroll-behavior: contain`）。

1. **顶栏（`44px`，单行）**
   - 左：导航折叠按钮（`B` / `[`）、`文件` 抽屉触发器（`O`，带会话数徽标）、当前文件摘要 `#activeFileMeta`（格式 / 文件名 / 包数 / 流数，空状态隐藏）。
   - 中：`检索与命令…`（`Ctrl+K` / `/`）、明文标签命中读数 `#topbarHitReadout`（`Flag：… [复制]` 或 `Shiro 密钥：… [复制]`，**禁止无标签纯色胶囊**）。
   - 右：`Shiro / WS Key`、`Flag 前缀`、`重跑`（`Ctrl+Enter`）、`钉选`（`P`）、`导出 MD`（`Ctrl+E`）、快捷键说明（`?`）。
2. **左侧垂直导航（`184px`，可折叠至 `48px` 图标轨）**
   - 按工作流分 4 组、共 13 个视图：
     - `概览`：速览（`1`）、深度取证（`2`）
     - `协议与包`：HTTP（`3`）、DNS（`4`）、会话流（`5`）、数据包（`6`）
     - `专项`：盲注（`7`）、Webshell（`8`）、隐蔽通道（`9`）、USB 键鼠（`0`）、文件与凭据（`-`）
     - `工具`：解码器（`=`，支持离线可用）、AI JSON
   - 折叠态隐藏文字/分组标题/数字徽标，仅保留居中 SVG 图标与 `title` 提示。
3. **主工作区**：空状态为克制的居中单列拖入区（零卡片堆砌）；载入后直接铺满 `#tabBody`，不再叠加横向 Tab 栏。
4. **按需文件抽屉（`320px`，`O` 键）**：左侧滑出，承载上传区、会话历史切换/删除与可折叠 `开发自测样本`；载入成功后自动收起。全局全窗口拖拽始终可用。
5. **底栏（`1.625rem`）**：左侧纯文本引擎状态 `#sbEngine`（无装饰圆点）、SHA-256 摘要/链接类型、警告按钮 `#sbWarnBtn`；右侧上下文快捷键提示与持久化比例缩放控件 `#sbScaleGroup`（`−` / `自动 XX%` / `+`，`Alt+-` / `Alt+=` / `Alt+0`）。

### 流体比例与响应式断点
- **高分屏/大屏比例**：`html { font-size: clamp(16px, calc(12.6px + 0.28vw), 24px); }`（`1280px→16.18px`、`1920px→17.98px`、`2560px→19.77px`、`3840px→23.35px`），手动覆盖时切换 `html[data-ui-scale="manual"]` + `--ui-scale-px`（`localStorage['et_pcap_ui_scale']`）；USB `<canvas>` 与沙箱 HTML 预览 `<iframe>` 实时读取计算后的根字号同步缩放。
- `<= 1360px`：`#activeFileMeta` 上限 `11.25rem`，`#topbarHitReadout` 上限 `15rem`，`keyInput` `7.25rem`，`flagInput` `5rem`，搜索框 `7.75–9.5rem`。
- `<= 1280px`：隐藏 `#activeFileMeta .af-stat`（保留格式与文件名），`#topbarHitReadout` 上限 `12rem`（截断值，`复制` 按钮永不挤压），`keyInput` `6.75rem`，`flagInput` `4.5rem`。
- `<= 1120px`：`#activeFileMeta` 上限 `7.75rem`，`#topbarHitReadout` 上限 `9.5rem`，隐藏搜索框内 `Ctrl+K` 键帽，`.ov-metrics` 转为 `3×2` 网格。
- `<= 920px`：双列网格（`.ov-2col` / `.grid-2` / `.sc-grid`）折叠为单列，隐藏 `#activeFileMeta`。

## 4. Core View Patterns
- **速览（`overview`）**：单列自然纵向阅读流（`.overview-flow`，`max-width: 1120px`），按 `结论摘要`（含明文 Flag/Shiro Key 行与 6 格水平数字条）→ `攻击链时间线` → `主机画像` + `协议分布 / Top 会话流` → `异常规则命中` + `可读字符串摘录` 顺排。
- **HTTP（`http`）**：保留左右主从分栏与可拖拽分隔条；2 行固定详情头（第 1 行 URL + 操作，第 2 行分段视图 `分栏 | 参数 | 请求 | 响应 | Hex | 预览` + 元信息）；选中事务自动运行 `smartExtractBlobs` 并在正文上方渲染可折叠 `自动识别线索 (N)`。
- **会话流（`stream`）**：`updateStreamContent()` 加载完成即自动触发 `smartExtractBlobs`，有命中时展示 `自动提取 (N)` 横条并同步 `#stAutoCount`（支持复制 / 送解码器 / 钉选 / HTML 预览）。
- **沙箱 HTML 预览（安全契约）**：
  - 所有 HTML 预览 `<iframe>` 必须使用**空属性** `sandbox=""` 与 `referrerpolicy="no-referrer"`（严禁 `allow-scripts` / `allow-same-origin` / `allow-forms`）。
  - HTML 内容必须先写入内存 Map，再于挂载后通过 JS DOM 属性 `frame.srcdoc = ...` 注入（禁止拼入 `innerHTML` 属性串）。
  - `srcdoc` 注入 CSP meta：`default-src 'none'; style-src 'unsafe-inline'; img-src data:;`。
  - 提供 `白底模拟浏览器`（`--preview-light-bg`）与 `暗底预览`（`--bg-base`）切换，并附带 `overflow-wrap: anywhere; word-break: break-word; pre, code { white-space: pre-wrap; } img { max-width: 100%; height: auto; }` 防止长 Base64 帧横向裁切。
- **USB 键鼠画布**：暗色 `<canvas>` 颜色与字体实时通过 `getCssToken()` 读取 `:root` 变量。

## 5. Typography, Controls & Craft Guardrails
- **排版**：根字号 `16px`，抗锯齿仅设在 `html`；`line-height` 用无单位值（标题 `1.25`，正文 `1.5`）；标题 `text-wrap: balance`、段落 `text-wrap: pretty`；所有计数/包号/耗时/字节使用 `.num`（`tabular-nums`）；界面省略号用 `…`，禁止 ASCII `...`。
- **交互与无障碍**：
  - 所有纯图标按钮必须提供 `aria-label` 与 `title`；弹窗与抽屉支持 `Tab` 焦点陷阱与 `Esc` 关闭。
  - `:focus-visible` 即时显示 `2px solid var(--accent)`（`offset: 1px`）；`:hover` 规则全部包裹在 `@media (hover: hover)` 内。
  - 筛选输入框必须使用局部 DOM 更新函数（`updateOverviewStrings` / `updateHttpListAndDetail` / `updateDnsRows` / `updateStreamList` / `updateStreamContent` / `updatePacketRows`），禁止在 `oninput` 内重绘整个 `#tabBody` 导致失焦或打断中文 IME。
  - `user-select: none` 仅用于 `.split-resizer` 和 `canvas`；内容图片使用 `outline: 1px solid var(--img-outline); outline-offset: -1px;`。
- **硬性禁令（Anti-Slop Floor）**：
  - 禁止卡片套卡片、紫色到蓝色渐变、径向光晕、装饰性圆点、Emoji 图标。
  - 禁止 `text-transform: uppercase` 或大字距全大写标签（标签与表头用正文 UI 字体、自然大小写、更小一档字号）。
  - 禁止用中圆点（`·`）拼接元信息（改用 flex gap、表格列或 1px 细分割线）。
  - 禁止外部 CDN、字体链接或运行时 npm 依赖（100% 离线单文件可用）。

## 6. Keyboard Shortcuts
| 范围 | 快捷键 | 行为 |
| --- | --- | --- |
| 全局 | `O` | 打开 / 关闭文件抽屉 |
| 全局 | `B` / `[` | 折叠 / 展开左侧导航栏 |
| 全局 | `Ctrl+K` / `/` | 命令面板与全局检索 |
| 全局 | `Ctrl+O` | 选择本地抓包文件 |
| 全局 | `Ctrl+Enter` | 使用当前 Key / Flag 前缀重跑 |
| 全局 | `Ctrl+E` | 导出 Markdown 报告 |
| 全局 | `?` / `Esc` | 快捷键速查 / 关闭弹窗或失焦 |
| 全局 | `Alt+=` / `Alt+-` / `Alt+0` | 界面比例放大 / 缩小 / 恢复自动缩放 |
| 视图 | `1`–`9` / `0` / `-` / `=` | 直达速览至解码器（`Alt+←/→` 切换全部视图含 AI JSON） |
| 研判 | `J` / `K` / `↑` / `↓` | 当前列表上下切换 |
| HTTP | `F` / `G` / `D` | 仅高信号筛选 / 跟踪会话流 / 发送到解码器 |
| 通用 | `P` / `C` | 钉选当前项或开抽屉 / 复制首个 Flag 或 Shiro Key |
| USB | `Space` / `R` | 播放暂停 / 重置画布视角 |

## 7. Exports
- 实现文件（离线单文件）：[webui/index.html](webui/index.html)
- 静态审查命令：`node "<sloplint.mjs>" "webui/index.html" --scope app`
- 当前基线：`0 FAIL / 0 REFLEX / 1 WARN`（仅 `.drawer` 阴影边框提示）。后续若新增独立页面或需要 Tailwind / DTCG Token 导出，在此章节追加说明，不覆盖既有 `:root` 语义。
