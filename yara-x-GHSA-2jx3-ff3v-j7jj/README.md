# [N-day] yara-x `Rules::deserialize` 未校验反序列化 复现（YASA Rust 支持版）

> 目标：用 Sylith-Stack Rust 支持开发版 YASA 复现公开漏洞 GHSA-2jx3-ff3v-j7jj（`yara-x` 安全 API `Rules::deserialize` 未校验反序列化导致内存破坏/UB）。
> 声明：仅进行静态代码分析与本地源码审查，不包含实际利用脚本、不测试线上实例。

## 基本信息

| 字段 | 内容 |
| --- | --- |
| 目标项目 | [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x)（GitHub Stars ≈ 1,457，满足 ≥1000 要求） |
| 漏洞编号 | **GHSA-2jx3-ff3v-j7jj**（Medium；截至 2027-01-02 未分配 CVE ID） |
| 漏洞类型 / CWE | 不安全/未校验反序列化（CWE-502） |
| 受影响版本 | `yara-x <= 1.18.0`（修复 `1.19.0`） |
| 复现版本 | commit `4fbaf55606e06af6e109d02b764a9190edf8c4ed`（2026-06-24，修复 commit 的父提交） |
| 官方修复 commit | `25efa375572efcfbe880a263ee3b0932d4b61a24`（校验反序列化规则结构，v1.19.0） |
| YASA 版本 | YASA-Engine `Sylith-Stack/YASA-Engine@dev` `879fd8e` + 本批复现 PR #5（切片污点传播）构建的 `dist`；YASA-UAST `Sylith-Stack/YASA-UAST@dev` `021fcacb`，`uast4rs` debug binary |
| 使用的 Checker | `taint_flow_rust_input` |
| 目标语言 | Rust（yara-x compiler / bincode 反序列化） |

## 根因与链路

- 入口：公开安全 API `Rules::deserialize<B>(bytes: B)`（`lib/src/compiler/rules.rs:221`），接受任意 `B: AsRef<[u8]>` 字节序列。
- 源码点（规则标记为污点源）：`bytes` 参数（`rules.rs:221-225`）。
- Sink（`rules.rs:248-252`）：跳过 MAGIC + version 头后，直接对不可信尾部字节调用：
  ```rust
  let (mut rules, _len): (Self, usize) =
      bincode::serde::decode_from_slice(
          &bytes[data_offset..],
          bincode::config::standard(),
      )?;
  ```
- 危害：deserialize 恢复的 `Rules` 内部包含 `sub_patterns: Vec<(PatternId, SubPattern)>`、`atoms`、`lit_pool: BStringPool` 等查找表，后续安全 API（如 `Rules::get_sub_pattern`、`Metadata::next`）假定结构不变量成立并执行 `unsafe { get_unchecked }` / `to_str_unchecked`；crafted 字节可导致越界读与非法 UTF-8 UB（advisory 描述为 memory corruption / UB）。
- 修复提交 `25efa375` 对反序列化结果校验最大 `SubPatternId` 不超过 `sub_patterns.len()`，并将 `to_str_unchecked` 改为 `to_str().unwrap()` 等；同时文档标明不得反序列化不可信字节（v1.19.0）。

## YASA 配置

规则文件：`rule_config_yara_x.json`

- `TaintSource`: `path: "bytes"`，`scopeFile: "lib/src/compiler/rules.rs"`，`scopeFunc: "deserialize"`
- `entrypoints`: `filePath: "lib/src/compiler/rules.rs"`，`functionName: "deserialize"`，`funcReceiverType: "Rules"`，`attribute: "RustApi"`
- `sinks`: `fsig: "bincode.serde.decode_from_slice"`，`args: ["0"]`，`attribute: "RustDeserialization"`

> 说明：该复现同时暴露了两个规则/分析器缺口，已分别提交 PR：
> 1. Rust 切片表达式 `&bytes[data_offset..]` 在 `MemberAccess(computed) -> SliceExpression` 处会丢失污点（基类 `processSliceExpression` 返回 `undefined`），导致修复前 `Sinks matched 1 / Findings 0`；PR #5 修复后命中；
> 2. 默认反序列化规则未覆盖 `bincode::serde::decode_from_slice` 等 bincode v2 serde API；PR #7 补充。

## 复现命令

```bash
cd /tmp/pr-rust-slice-taint   # 包含 PR #5 切片污点传播修复
node dist/main.js \
  --sourcePath /tmp/audit-targets/yara-x \
  --language rust \
  --uastSDKPath /tmp/rust-parser-target/debug/uast4rs \
  --checkerIds taint_flow_rust_input \
  --ruleConfigFile <此目录>/rule_config_yara_x.json \
  --report /tmp/yasa-yara-x
```

## 结果

- YASA 统计：Files analyzed **302**，Total time **72.99s**，Sources marked **5**，Sinks matched **1**，Valid entrypoints **21**，**Findings: 1**
- Finding：`lib/src/compiler/rules.rs:249` `bincode::serde::decode_from_slice(&bytes[data_offset..], ...)`，`sinkRule: bincode.serde.decode_from_slice`，`sinkAttribute: RustDeserialization`
- 污点链路：`rules.rs:221-225 bytes` → `:250 &bytes[data_offset..]`（切片）→ `:249 bincode::serde::decode_from_slice` sink

证据：
- `evidence/yasa-stdout.log`
- `evidence/report.sarif`
- `evidence/scan_summary.json`

## 关联规则/分析器 PR

- PR #5（`feat(rust-analyzer): propagate taint through slice expressions`）：https://github.com/Sylith-Stack/YASA-Engine/pull/5
- PR #7（`feat(rust-rules): add bincode serde decode deserialization sinks`）：https://github.com/Sylith-Stack/YASA-Engine/pull/7