# [N-day] mistral.rs Media Loader 未认证 SSRF / 任意本地文件读 复现（YASA Rust 支持版）

> 目标：用 Sylith-Stack Rust 支持开发版 YASA 复现公开漏洞 GHSA-wfgq-w7cq-qj7j（`mistralrs-server-core` 媒体加载器未授权 SSRF 与任意本地文件读取）。
> 声明：仅进行静态代码分析与本地源码审查，不包含实际利用脚本、不测试线上实例。

## 基本信息

| 字段 | 内容 |
| --- | --- |
| 目标项目 | [EricLBuehler/mistral.rs](https://github.com/EricLBuehler/mistral.rs)（GitHub Stars ≈ 7,997，满足 ≥1000 要求） |
| 漏洞编号 | **GHSA-wfgq-w7cq-qj7j**（High；截至 2027-01-02 未分配 CVE ID） |
| 漏洞类型 / CWE | SSRF（CWE-918）+ 任意本地文件读（CWE-22/CWE-73） |
| 受影响版本 | Crate `mistralrs-server-core <= 0.8.17`（修复版本 `0.8.18`） |
| 复现版本 | commit `7af17b627a88533d2fe6e192ed8db6c908e5ce5a`（修复 commit 的直接父提交） |
| 官方修复 commit | `74793379649febc758b6a0d4b71aa6aeabc80f9c`（`fix(server): harden remote media fetching (#2263)`） |
| YASA 版本 | YASA-Engine `Sylith-Stack/YASA-Engine@dev` `9f92722`；YASA-UAST `Sylith-Stack/YASA-UAST@dev` `021fcacb`，`uast4rs` debug binary |
| 使用的 Checker | `taint_flow_rust_input` |
| 目标语言 | Rust（mistralrs-server-core，tokio::fs + reqwest） |

## 根因与链路

- 入口：OpenAI 兼容接口的 `image_url`/`audio_url` 内容由 `chat_completion.rs` 传入 `parse_image_url` / `parse_audio_url`（`mistralrs-server-core/src/util.rs:45` / `:91`）；advisory 说明服务器默认无认证，请求方可直接提供任意 URL 或本地路径。
- 源码点（规则标记为污点源）：`url_unparsed: &str` 参数。
- 危险操作（`util.rs`）：
  - `:46` 先尝试 `url::Url::parse(url_unparsed)`，失败则 `:48` `File::open(url_unparsed).await`（探测/打开本地路径）；
  - `:59-64` 若为 `http`/`https` 直接 `reqwest::get(url.clone())`，没有任何 host/IP/allowlist 校验 → SSRF；
  - `:65-70` 若为 `file` scheme，`url.to_file_path()` 后 `File::open(&path)`，可读取服务器进程权限内任意文件。
- `parse_audio_url` 使用相同逻辑；`input_files.rs`/`video.rs` 也采用类似模式。

## YASA 配置

规则文件：`rule_config_mistralrs.json`

- `TaintSource`: `path: "url_unparsed"`，`scopeFile: "util.rs"`，`scopeFunc: "parse_image_url"`
- `entrypoints`: `filePath: "util.rs"`，`functionName: "parse_image_url"`
- `sinks`:
  - `fsig: "reqwest.get"`，`args: ["0"]`，`attribute: "RustSSRF"`
  - `fsig: "tokio.fs.File.open"`，`args: ["0"]`，`attribute: "RustPathTraversal"`

> 说明：默认 Rust SSRF 规则已包含 `reqwest.get`；但 opt-in `rule_config_rust_path.json` 原先只有 `std.fs.File.open`/`create`，缺少 `tokio.fs.File.open`，因此该 N-day 的任意文件读部分在默认 path 规则下会漏报。PR #1 已将 `tokio.fs.File.open/create` 等补入 path 规则。

## 复现命令

```bash
cd /tmp/rust-support-check/engine
node dist/main.js \
  --sourcePath /tmp/audit-targets/mistralrs/mistralrs-server-core/src \
  --language rust \
  --uastSDKPath /tmp/rust-parser-target/debug/uast4rs \
  --checkerIds taint_flow_rust_input \
  --ruleConfigFile <此目录>/rule_config_mistralrs.json \
  --report /tmp/yasa-mistralrs
```

## 结果

- YASA 统计：Files analyzed **68**，Total time **9.96s**，Sources marked **5**，Sinks matched **3**，Valid entrypoints **1**，**Findings: 3**
- 3 条 finding 均在 `mistralrs-server-core/src/util.rs`：
  1. Line **48**：`File::open(url_unparsed)`，`sinkRule: tokio.fs.File.open`，`sinkAttribute: RustPathTraversal`
  2. Line **61**：`reqwest::get(url.clone())`，`sinkRule: reqwest.get`，`sinkAttribute: RustSSRF`
  3. Line **70**：`File::open(&path)`，`sinkRule: tokio.fs.File.open`，`sinkAttribute: RustPathTraversal`
- 污点链路：`util.rs:45 url_unparsed` → `:48 / :61 / :70` sinks。

证据：
- `evidence/yasa-stdout.log`
- `evidence/report.sarif`
- `evidence/scan_summary.json`

## 官方修复

修复 commit `7479337` 新增 `mistralrs-server-core/src/media_source.rs`，为服务器请求媒体源引入 `MediaSourcePolicy::ServerRequest`（解析后 IP 范围限制、重定向策略、大小限制等），并将 `chat_completion.rs` 等入口切换为 `parse_image_url_for_server` / `parse_audio_url_for_server` / `parse_video_url_for_server`。

## 关联规则改进

- PR #1（`feat(rust-rules): expand path traversal sink coverage`）：补充 `tokio.fs.File.open/create` 及更多 std/tokio fs sink。
- URL: https://github.com/Sylith-Stack/YASA-Engine/pull/1