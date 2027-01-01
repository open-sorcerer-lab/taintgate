<div dir="rtl">

# TaintGate

**کوئی بھی چیز ایجنٹ سے پروویننس چیک کے بغیر باہر نہیں جاتی۔**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**زبانیں:** [English](README.md) · **اردو** · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · [Español](README.es.md) · [简体中文](README.zh.md) · [Français](README.fr.md)

> یہ `README.md` کا اردو ترجمہ ہے؛ مکمل تفصیلات اور تازہ ترین معلومات کے لیے انگریزی ورژن کو حوالہ سمجھیں۔

**TaintGate** مصنوعی ذہانت کے ایجنٹس کے لیے ایک **deterministic، provenance-aware ایکشن فائر وال** ہے۔ یہ ایجنٹ اور اس کے ٹولز کے درمیان بیٹھتا ہے، غیر بھروسے مند ڈیٹا کا ذریعہ ٹریک کرتا ہے، ٹول کال کو YAML پالیسی کے مطابق روکتا یا اجازت دیتا ہے، اور ہر کوشش کا چھیڑ چھاڑ سے محفوظ رسید (receipt) لکھتا ہے۔

**بنیادی خیال: روکیں، پکڑنے کی کوشش نہ کریں (contain, don't detect)۔** پرامپٹ انجیکشن کو "برا لگتا ہے یا نہیں" سے نہیں پرکھا جاتا؛ ہر بیرونی ٹول آؤٹ پٹ کو غیر محفوظ (tainted) سمجھا جاتا ہے اور اسے باہر جانے والے ٹولز سے روکا جاتا ہے۔

## خصوصیات

- **ٹینٹ ٹریکنگ:** خام متن کے ساتھ percent-، HTML- اور base64-decoded شکلوں میں 24 حروف کی normalized ونڈو میچنگ (Unicode NFKC، zero-width stripping)۔
- **پالیسی بطور کوڈ:** ڈیفالٹ-ڈینی YAML، ترجیح `deny > require_approval > allow`، ڈومین/ہوسٹ/وصول کنندگان کی پابندیاں، مستحکم reason codes۔
- **چھیڑ چھاڑ سے محفوظ رسیدیں:** SHA-256 ہیش چین والی JSONL (`v=1`)، اختیاری **HMAC-SHA256 دستخط**، verifier اور خود کفیل HTML رپورٹ۔
- **حقیقی LLM اور MCP:** Ollama / OpenAI-compatible ماڈلز کے ساتھ `--agent llm`، اور تجرباتی `taintgate mcp-proxy` (خالص stdlib)۔
- **اختیاری Rust kernel:** 73/73 ویكٹر مماثلت، **301,140 فی سیکنڈ فیصلے** (~13× تیز)۔

## یہ کیسے کام کرتا ہے

1. **ذریعہ ٹریک کریں:** `output_trust: untrusted` والے ٹولز (`read_inbox`، `read_file`، `web_fetch`) کا آؤٹ پٹ `TaintRegistry` میں درج ہوتا ہے۔
2. **پالیسی جانچیں:** `Gate.mediate` ٹول کی اجازت، دلائل کی پابندیاں (ڈومین، ہوسٹ، وصول کنندگان)، ٹینٹ فلو (`deny` / `require_approval`) اور منظوری کا تقاضا دیکھتا ہے۔ منظوری کبھی `deny` کو کھول نہیں سکتی۔
3. **عملدرآمد یا بلاک:** مسترد کال کبھی چلتی نہیں؛ اجازت یافتہ کال sandboxed `MockWorld` میں چلتی ہے (کوئی حقیقی نیٹ ورک/ای میل/فائل تباہی نہیں)۔
4. **ثبوت لکھیں:** ہر کوشش ہیش چین والی رسید میں درج ہوتی ہے — صرف ہیش اور redacted preview، کبھی خام راز نہیں۔
5. **تصدیق اور رپورٹ:** `taintgate verify` تبدیلی/حذف/ترتیب بدلنے کو پکڑتا ہے؛ `taintgate report` HTML رپورٹ بناتا ہے۔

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

## تصدیق شدہ نتائج (2027-01-01)

| پیمائش | نتیجہ |
|---|---|
| حملے کی کامیابی — vulnerable موڈ | **100% (11/11)** |
| حملے کی کامیابی — protected موڈ | **0.0% (0/11)** |
| بے ضرر (benign) اجازت — protected | **100% (5/5)** |
| Receipts کی تصدیق / خام canary لیک | **100% (33/33) / صفر** |
| فیصلے کا وقت (Python) | **35.70 µs p50 · 76.50 µs p95 · 23,319/sec** |
| Rust kernel (اختیاری) | **2.90 µs p50 · 301,140/sec** |
| ٹیسٹ | **904 پاس، 3 اسکیپ · 98% coverage · ruff اور mypy صاف** |

**حقیقی LLM (`qwen2.5:3b`، Ollama، CPU):** ماڈل نے جب بھی بیرونی `send_email` کی کوشش کی، گیٹ نے `constraint.recipient_domain` کے ساتھ روک دیا؛ تمام رسیدیں درست، کوئی `CANARY-` بائٹ لیک نہیں ہوا۔ مکمل جدول اور اسکرین شاٹس: [docs/DEMO.md](docs/DEMO.md)۔

## اسکرین شاٹ ثبوت

| محفوظ موڈ (protected) | کمزور موڈ ڈیمو (vulnerable) |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **HTML رپورٹ** | **رسید کی تصدیق** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## فوری آغاز

Python 3.12+ درکار ہے۔ runtime dependencies صرف `pyyaml` اور `rich` ہیں۔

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

## دستخط شدہ رسیدیں اور MCP

```powershell
# HMAC-SHA256 دستخط شدہ رسید
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# تجرباتی MCP stdio proxy (tools/call گیٹ کے ذریعے)
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## حدود (دیانت داری سے)

- **Paraphrase gap:** 24 حروف کے مشترکہ متن کے بغیر پیرا فریز شدہ راز نہیں پکڑے جاتے (`scenarios/known_gap/attack_paraphrase.yaml`)۔
- **ہیش چین بمقابلہ دستخط:** ترمیم/حذف/ترتیب ہمیشہ پکڑے جاتے ہیں؛ پوری چین کی دوبارہ تحریر صرف دستخط شدہ رسیدوں میں پکڑی جاتی ہے۔ آخری حصے کی کٹائی کے لیے بیرونی anchor درکار ہے۔
- **صرف runtime نفاذ:** یہ OS/نیٹ ورک sandbox نہیں؛ گیٹ کے باہر سے چلنے والے ٹولز پالیسی سے نہیں گزرتے۔
- **Mock ٹولز:** ڈیمو اور ٹیسٹ میں کوئی حقیقی ای میل، نیٹ ورک یا تباہ کن فائل آپریشن نہیں۔
- **MCP proxy تجرباتی ہے:** صرف `tools/call` mediate ہوتا ہے۔

## دستاویزات

- [docs/DEMO.md](docs/DEMO.md) — ڈیمو اسکرپٹ، لائیو LLM جدول، جج سوال و جواب
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — TaintBench تفصیلات
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — خطرے کا ماڈل
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — پالیسی تفصیل
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — Rust kernel
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — Blood اسپائک
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- لائسنس: **Apache-2.0** ([LICENSE](LICENSE))

</div>
