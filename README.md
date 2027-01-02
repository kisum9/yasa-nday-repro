# YASA N-day 漏洞复现汇总（kisum9）

本仓库用于记录在「YASA 开源共建计划（OSCP）」与「国内开源社区贡献赛道（YASA 开源社区）」中使用 **YASA-Engine v0.3.3**（Rust 案例使用 Sylith-Stack Rust 支持开发版）对高星开源项目（GitHub Stars ≥ 1,000）已知 CVE 进行静态污点分析复现的完整报告、规则配置与原始证据（stdout 日志、SARIF 2.1.0 报告）。

> 合规声明：本仓库所有复现均仅针对公开 CVE 开展**静态代码分析（SAST）**，不包含任何攻击利用脚本，未对任何公网目标实施测试。

## 复现清单

| # | 语言 | 目标项目（Stars） | CVE 编号 | 漏洞类型 | YASA 检出结果 | 报告链接 |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | Go | [gogs/gogs](https://github.com/gogs/gogs)（48,104） | `CVE-2024-39931` | 内部 `.git` 文件删除 / 路径穿越（Critical） | 命中 1 条（0 误报，内置 `os.Remove` Sink） | [gogs-CVE-2024-39931/README.md](gogs-CVE-2024-39931/README.md) |
| 2 | Python | [mlflow/mlflow](https://github.com/mlflow/mlflow)（30,926） | `CVE-2026-53995` | FileStore Trace ID 路径穿越 / 任意文件写（High） | 跨文件命中 `codecs.open` 写入/读取（14 条路径穿越） | [mlflow-CVE-2026-53995/README.md](mlflow-CVE-2026-53995/README.md) |
| 3 | JavaScript | [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma)（96,141） | `CVE-2024-56331` | Playwright RealBrowser 本地文件包含 LFI（Medium） | 命中 1 条（0 误报，`page.goto` Sink） | [uptime-kuma-CVE-2024-56331/README.md](uptime-kuma-CVE-2024-56331/README.md) |
| 4 | Rust | [rustfs/rustfs](https://github.com/rustfs/rustfs)（37,726） | `CVE-2025-68705` | RPC `read_file_stream` 路径穿越 / 任意文件读（High，CWE-22） | Rust 支持版 YASA 命中 2 条（`fs.rs:137/139`，`RustPathTraversal`） | [rustfs-CVE-2025-68705/README.md](rustfs-CVE-2025-68705/README.md) |
| 5 | Rust | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)（73,602） | `CVE-2026-47160` | Icon 端点 SSRF（Medium，CWE-918） | Rust 支持版 YASA 命中 7 条（同一 `CLIENT.get` Sink，`RustSSRF`） | [vaultwarden-CVE-2026-47160/README.md](vaultwarden-CVE-2026-47160/README.md) |
| 6 | Rust | [ontola/atomic-server](https://github.com/ontola/atomic-server)（1,661） | `CVE-2026-69156` | `/download` 路径穿越 / 任意文件读（High，CWE-22） | Rust 支持版 YASA 命中 1 条（`download.rs:61`，`NamedFile.open`，`RustPathTraversal`） | [atomic-server-CVE-2026-69156/README.md](atomic-server-CVE-2026-69156/README.md) |
| 7 | Rust | [ontola/atomic-server](https://github.com/ontola/atomic-server)（1,661） | `CVE-2026-69158` | `/bookmark` 未认证全回显 SSRF（High，CWE-918） | Rust 支持版 YASA 命中 1 条（`helpers.rs:64`，`ureq.Agent.get`，`RustSSRF`） | [atomic-server-CVE-2026-69158/README.md](atomic-server-CVE-2026-69158/README.md) |
| 8 | Rust | [EricLBuehler/mistral.rs](https://github.com/EricLBuehler/mistral.rs)（7,997） | `GHSA-wfgq-w7cq-qj7j` | 媒体加载器未认证 SSRF + 任意本地文件读（High） | Rust 支持版 YASA 命中 3 条（`util.rs:48/70` `tokio.fs.File.open`、`:61` `reqwest.get`） | [mistralrs-GHSA-wfgq-w7cq-qj7j/README.md](mistralrs-GHSA-wfgq-w7cq-qj7j/README.md) |
| 9 | Rust | [modelcontextprotocol/rust-sdk](https://github.com/modelcontextprotocol/rust-sdk)（4,304） | `GHSA-c9xm-49cp-xcr9` | OAuth `resource_metadata` SSRF（Medium，CWE-918） | Rust 支持版 YASA 命中 1 条（`auth.rs:1590`，`get`，`RustSSRF`） | [rmcp-GHSA-c9xm-49cp-xcr9/README.md](rmcp-GHSA-c9xm-49cp-xcr9/README.md) |
| 10 | Rust | [Hmbown/CodeWhale](https://github.com/Hmbown/CodeWhale)（41,320） | `CVE-2026-75912` | `git_blame` 参数注入 / 任意文件读（High，CWE-88） | Rust 支持版 YASA 命中 1 条（`git_history.rs:454`，`args`，`RustCommandInjection`） | [codewhale-CVE-2026-75912/README.md](codewhale-CVE-2026-75912/README.md) |
| 11 | Rust | [Hmbown/CodeWhale](https://github.com/Hmbown/CodeWhale)（41,320） | `CVE-2026-75913` | `git_show` 参数注入 / 任意文件写（High，CWE-88） | Rust 支持版 YASA 命中 1 条（`git_history.rs:454`，`args`，`RustCommandInjection`） | [codewhale-CVE-2026-75913/README.md](codewhale-CVE-2026-75913/README.md) |
| 12 | Rust | [astral-sh/uv](https://github.com/astral-sh/uv)（94,202） | `CVE-2026-104843` | Windows wheel 解压路径穿越 / 任意文件写（Medium，CWE-22） | Rust 支持版 YASA 命中 3 条（`stream.rs:228/262/267`，`fs_err.create_dir_all`/`fs_err.OpenOptions.open`，`RustPathTraversal`） | [uv-CVE-2026-104843/README.md](uv-CVE-2026-104843/README.md) |
| 13 | Rust | [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x)（1,457） | `GHSA-2jx3-ff3v-j7jj` | `Rules::deserialize` 未校验反序列化导致内存破坏 / UB（Medium，CWE-502） | Rust 支持版 YASA 命中 1 条（`rules.rs:249`，`bincode.serde.decode_from_slice`，`RustDeserialization`） | [yara-x-GHSA-2jx3-ff3v-j7jj/README.md](yara-x-GHSA-2jx3-ff3v-j7jj/README.md) |

## 工具版本与校验

- **YASA-Engine**：`v0.3.3`（Linux x64 Release）
  - `yasa-engine-linux-x64` SHA-256：`7587459c44eb688292c797c6412df0584d721d99c59002fd40479f1c2b8d2bdf`
  - `uast4go-linux-amd64` SHA-256：`f5065fd0f5b49842753ae65b52f3ad81df23ca35045ae34087518f835492d3bf`
  - `uast4py-linux-amd64` SHA-256：`518cd3438b4d03a28737b2b3056d979f30a8fa04e39e3f24e77b7bcba4835e30`
- **提交位置**：[antgroup/YASA-Engine#57](https://github.com/antgroup/YASA-Engine/issues/57)

## Rust 支持版 YASA 说明

Rust 语言案例（#4–#13）使用开发者 fork 的 Rust 支持开发版进行扫描：

- 案例 #4、#5：YASA-Engine `Sylith-Stack/YASA-Engine` `dev` @ `77fc8041`
- 案例 #6–#9：YASA-Engine `Sylith-Stack/YASA-Engine` `dev` @ `9f92722`（#7 额外使用规则/分析器 PR #3 的修复构建，以正确推断 `ureq::Agent` builder 返回值）
- 案例 #10–#13：YASA-Engine `Sylith-Stack/YASA-Engine` `dev` @ `879fd8e`（#13 额外使用 PR #5 的切片污点传播修复构建）
- YASA-UAST：`Sylith-Stack/YASA-UAST` `dev` @ `021fcacb`（`parser-Rust` / `uast4rs`）
- Checker：`taint_flow_rust_input`
- 复现命令：`node dist/main.js --sourcePath <项目> --language rust --uastSDKPath <uast4rs> --checkerIds taint_flow_rust_input --ruleConfigFile <rule_config_rust*.json> --report <dir>`

### 基于 N-day 复现提出的 Rust 规则/分析器 PR

- [#1 feat(rust-rules): expand path traversal sink coverage](https://github.com/Sylith-Stack/YASA-Engine/pull/1)
- [#2 feat(rust-rules): expand SSRF HTTP client sink coverage](https://github.com/Sylith-Stack/YASA-Engine/pull/2)
- [#3 fix(rust-analyzer): infer HTTP client builder return types](https://github.com/Sylith-Stack/YASA-Engine/pull/3)
- [#4 fix(rust-checker): match wildcard fsig together with calleeType](https://github.com/Sylith-Stack/YASA-Engine/pull/4)
- [#5 feat(rust-analyzer): propagate taint through slice expressions](https://github.com/Sylith-Stack/YASA-Engine/pull/5)
- [#6 feat(rust-rules): expand fs_err path traversal sinks](https://github.com/Sylith-Stack/YASA-Engine/pull/6)
- [#7 feat(rust-rules): add bincode serde decode deserialization sinks](https://github.com/Sylith-Stack/YASA-Engine/pull/7)
