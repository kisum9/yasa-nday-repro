# [N-day] rmcp OAuth `resource_metadata` SSRF 复现（YASA Rust 支持版）

> 目标：用 Sylith-Stack Rust 支持开发版 YASA 复现公开漏洞 GHSA-c9xm-49cp-xcr9（`rmcp` OAuth 客户端拉取服务端可控 `resource_metadata` URL 导致 SSRF）。
> 声明：仅进行静态代码分析与本地源码审查，不包含实际利用脚本、不测试线上实例。

## 基本信息

| 字段 | 内容 |
| --- | --- |
| 目标项目 | [modelcontextprotocol/rust-sdk](https://github.com/modelcontextprotocol/rust-sdk)（GitHub Stars ≈ 4,304，满足 ≥1000 要求） |
| 漏洞编号 | **GHSA-c9xm-49cp-xcr9**（Medium；截至 2027-01-02 未分配 CVE ID） |
| 漏洞类型 / CWE | SSRF（CWE-918） |
| 受影响版本 | Crate `rmcp < 2.0.0`（修复版本 `2.0.0`） |
| 复现版本 | commit `c330fede90e4729c234f8e87fdbc5ea27a1dd10c`（advisory 中 reviewed 的受影响快照，2026-05-18） |
| 官方修复 commit | `eb435c6f51864df74926ef115befce55c16b01ba`（`fix: block oauth metadata ssrf (#935)`） |
| YASA 版本 | YASA-Engine `Sylith-Stack/YASA-Engine@dev` `9f92722`；YASA-UAST `Sylith-Stack/YASA-UAST@dev` `021fcacb`，`uast4rs` debug binary |
| 使用的 Checker | `taint_flow_rust_input` |
| 目标语言 | Rust（rmcp OAuth transport / reqwest） |

## 根因与链路

- 攻击面：恶意/被控 MCP server 在 OAuth 发现流程中返回 `401` 及 `WWW-Authenticate` 头，携带 `resource_metadata="http://<internal-ip>/..."`。
- 源码点：`extract_www_authenticate_params()` 解析 `WWW-Authenticate` 中的 `resource_metadata=` 值，用 `Url::parse` 或 `base_url.join` 生成 `resource_metadata_url`，没有同源校验，也没有 loopback/RFC1918/link-local/IP 校验（`crates/rmcp/src/transport/auth.rs` 约 `1534-1580`）。
- 危险点（`auth.rs:1582-1595`）：
  ```rust
  async fn fetch_resource_metadata_from_url(
      &self,
      resource_metadata_url: &Url,
  ) -> Result<Option<ResourceServerMetadata>, AuthError> {
      ...
      let response = match self
          .http_client
          .get(resource_metadata_url.clone())
          ...
  ```
  `self.http_client.get(resource_metadata_url.clone())`（`:1592`）直接向服务端可控 URL 发起 GET；advisory 指出可用于探测/访问 localhost、云元数据端点、内网服务等。

## YASA 配置

规则文件：`rule_config_rmcp.json`

- `TaintSource`: `path: "resource_metadata_url"`，`scopeFile: "crates/rmcp/src/transport/auth.rs"`，`scopeFunc: "fetch_resource_metadata_from_url"`
- `entrypoints`: `filePath: "crates/rmcp/src/transport/auth.rs"`，`functionName: "fetch_resource_metadata_from_url"`
- `sinks`: `fsig: "get"`，`args: ["0"]`，`attribute: "RustSSRF"`，`scopeFile: "crates/rmcp/src/transport/auth.rs"`

> 说明：`AuthClient<C>` 的 `http_client` 是泛型字段（实例化时多为 `reqwest::Client`），当前 Rust 分析器不会把泛型 `C` 具体化为 `reqwest::Client`，因此这里用作用域限定的 `fsig: "get"` 规则建模 sink；PR #2 已补充 `reqwest::Client`/`reqwest::blocking::Client` 等显式客户端类型规则。

## 复现命令

```bash
cd /tmp/rust-support-check/engine
node dist/main.js \
  --sourcePath /tmp/audit-targets/rmcp \
  --language rust \
  --uastSDKPath /tmp/rust-parser-target/debug/uast4rs \
  --checkerIds taint_flow_rust_input \
  --ruleConfigFile <此目录>/rule_config_rmcp.json \
  --report /tmp/yasa-rmcp
```

## 结果

- YASA 统计：Files analyzed **118**，Total time **12.96s**，Sources marked **2**，Sinks matched **1**，Valid entrypoints **1**，**Findings: 1**
- Finding：`crates/rmcp/src/transport/auth.rs:1590`（链起始行；`.get(resource_metadata_url.clone())` 位于 `:1592`），`sinkRule: get`，`sinkAttribute: RustSSRF`
- 污点链路：`auth.rs:1584 resource_metadata_url` → `:1592 self.http_client.get(...)`。

证据：
- `evidence/yasa-stdout.log`
- `evidence/report.sarif`
- `evidence/scan_summary.json`

## 官方修复

修复 commit `eb435c6`（PR #935）在 `crates/rmcp/src/transport/auth.rs` 增加对 `resource_metadata` URL 的校验（同源/私网地址等限制），随后发布 `rmcp 2.0.0`。

## 关联规则改进

- PR #2（`feat(rust-rules): expand SSRF HTTP client sink coverage`）：补充 `reqwest::blocking::Client`、`ureq::Agent`、`awc::Client`、`surf::Client`、`isahc::HttpClient` 等 SSRF sink。
- URL: https://github.com/Sylith-Stack/YASA-Engine/pull/2