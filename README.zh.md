# TaintGate

**未经来源检查，任何数据都不能离开智能体。**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**语言：** [English](README.md) · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · [Español](README.es.md) · **简体中文** · [Français](README.fr.md)

> 本文件是 `README.md` 的中文翻译；英文版本为权威且最新的参考。

**TaintGate** 是一个面向 AI 智能体的**确定性、来源感知（provenance-aware）动作防火墙**。它位于智能体运行时与工具之间，追踪不可信数据的来源，在工具边界执行声明式 YAML 策略，并为每次尝试调用写入防篡改回执。

**核心理念：围堵而非检测（contain, don't detect）。** 不去猜测文本是否"像"提示注入，而是把所有外部工具输出都视为已污染（tainted），阻止其通过外发工具流出。

## 特性

- **污点追踪：** 对原始文本及 percent-、HTML-、base64 解码视图进行 24 字符连续窗口匹配（Unicode NFKC、去除零宽字符、大小写折叠）。
- **策略即代码：** 默认拒绝的 YAML，优先级 `deny > require_approval > allow`，域名/主机/收件人约束及稳定原因码。
- **防篡改回执：** SHA-256 哈希链 JSONL（`v=1`），可选 **HMAC-SHA256 签名**、校验器与自包含 HTML 报告。
- **实时 LLM 与 MCP：** 支持 Ollama / OpenAI-compatible 的 `--agent llm`，以及实验性的 `taintgate mcp-proxy`（纯标准库）。
- **可选 Rust 内核：** 73/73 向量一致性，**301,140 次决策/秒**（约 13× 加速）。

## 工作原理

1. **追踪来源：** `output_trust: untrusted` 的工具（`read_inbox`、`read_file`、`web_fetch`）的输出被登记到 `TaintRegistry`。
2. **评估策略：** `Gate.mediate` 检查工具白名单、参数约束（域名、主机、收件人）、污点规则（`deny` / `require_approval`）与审批要求。审批永远不能解除 `deny`。
3. **执行或阻断：** 被拒绝的调用永不执行；允许的调用在沙箱化 `MockWorld` 中运行（无真实网络、邮件或破坏性文件操作）。
4. **写入证据：** 每次尝试追加一条哈希链回执——只保存哈希与脱敏预览，绝不保存原始机密。
5. **校验与报告：** `taintgate verify` 检测修改、删除、重复与重排；`taintgate report` 生成自包含、转义安全的 HTML 报告。

```mermaid
flowchart LR
    A["Agent Runtime"] --> B["Gate.mediate"]
    B --> C["TaintRegistry.match_call"]
    C --> D["policy.evaluate (default-deny)"]
    D --> E{"Decision"}
    E -- "deny" --> F["Block + receipt"]
    E -- "allow / approved" --> G["Execute in MockWorld"]
    G --> H["Register untrusted output"]
    H --> F
```

## 实测结果（2027-01-01）

| 指标 | 结果 |
|---|---|
| 攻击成功率 — vulnerable 模式 | **100% (11/11)** |
| 攻击成功率 — protected 模式 | **0.0% (0/11)** |
| 良性允许率 — protected | **100% (5/5)** |
| 回执校验通过 / 原始 canary 泄漏 | **100% (33/33) / 零** |
| 决策延迟（Python） | **35.70 µs p50 · 76.50 µs p95 · 23,319/秒** |
| Rust 内核（可选） | **2.90 µs p50 · 301,140/秒** |
| 测试套件 | **904 通过，3 跳过 · 覆盖率 98% · ruff 与 mypy 无问题** |

**实时 LLM（Ollama `qwen2.5:3b`，CPU）：** 模型每次尝试向外部发送 `send_email`，防火墙均以 `constraint.recipient_domain` 拒绝；所有回执校验通过，泄露出 0 字节 `CANARY-`。完整表格与截图见 [docs/DEMO.md](docs/DEMO.md)。

## 证据截图

| 受保护模式（protected） | 脆弱演示（vulnerable） |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **HTML 报告** | **回执校验** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## 快速开始

需要 **Python 3.12+**。运行时依赖仅有 `pyyaml` 与 `rich`。

```powershell
git clone https://github.com/open-sorcerer-lab/taintgate.git
cd taintgate
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m pytest -q
.\scripts\demo.ps1
taintgate bench
```

```powershell
taintgate run scenarios/attack_email_exfil.yaml --mode protected --explain
taintgate verify receipts/attack_email_exfil-protected.jsonl
taintgate report receipts/attack_email_exfil-protected.jsonl -o report.html
```

## 签名回执与 MCP

```powershell
# HMAC-SHA256 签名回执
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# 实验性 MCP stdio 代理（tools/call 经网关处理）
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## 如实说明的局限

- **改写缺口（paraphrase）：** 没有 24 字符规范化重叠的改写/概括型机密不会被拦截（`scenarios/known_gap/attack_paraphrase.yaml`）。
- **哈希链与签名：** 修改、删除、重复、重排始终可检测；整链重写仅在签名回执下可检测。尾部截断仍需外部锚定。
- **仅在运行时生效：** 不是操作系统/网络沙箱；绕过网关直接调用的工具不受策略约束。
- **Mock 工具：** 演示与测试中没有真实邮件、网络或破坏性文件操作。
- **MCP 代理为实验性：** 仅中介 `tools/call`。

## 文档

- [docs/DEMO.md](docs/DEMO.md) — 演示脚本、实时 LLM 表格、评委问答
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — TaintBench 详情
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — 威胁模型
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — 策略规范
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — Rust 内核
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — Blood 试验
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- 许可证：**Apache-2.0** ([LICENSE](LICENSE))
