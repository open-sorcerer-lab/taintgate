<div dir="rtl">

# TaintGate

**لا شيء يغادر الوكيل دون التحقق من مصدره.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**اللغات:** [English](README.md) · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · **العربية** · [Español](README.es.md) · [简体中文](README.zh.md) · [Français](README.fr.md)

> هذه ترجمة عربية لملف `README.md`؛ النسخة الإنجليزية هي المرجع الأحدث والأكثر تفصيلاً.

**TaintGate** هو **جدار حماية إجراءات حتمي وواعٍ بالمصدر (provenance-aware)** لوكلاء الذكاء الاصطناعي. يجلس بين الوكيل وأدواته، ويتتبع مصدر البيانات غير الموثوقة، ويطبّق سياسة YAML تصريحية عند حدود الأداة، ويكتب إيصالاً محصّنًا ضد العبث لكل محاولة استدعاء.

**الفكرة الأساسية: الاحتواء بدلاً من الاكتشاف (contain, don't detect).** بدلاً من تخمين ما إذا كان النص "يشبه حقن الموجّهات"، يُعامَل كل ناتج أداة خارجية كبيانات ملوّثة (tainted) ويُمنع من الخروج عبر أدوات الإرسال.

## الميزات

- **تتبع التلوث (taint):** مطابقة نافذة متصلة من 24 حرفًا بعد التطبيع (NFKC، إزالة المحارف الخفية، توحيد حالة الأحرف) على النص الخام والصور المفكوكة percent- و HTML- و base64.
- **السياسة كشيفرة:** سياسة YAML ترفض افتراضيًا، بأولوية `deny > require_approval > allow`، وقيود على النطاقات والمضيفين والمستلمين، ورموز أسباب مستقرة.
- **إيصالات محصّنة ضد العبث:** سلسلة JSONL (`v=1`) بتجزئة SHA-256، مع **توقيعات HMAC-SHA256 اختيارية**، ومدقّق، وتقرير HTML مكتفٍ بذاته.
- **نماذج LLM حية و MCP:** `--agent llm` مع Ollama / OpenAI-compatible، وبروكسي `taintgate mcp-proxy` تجريبي (stdlib فقط).
- **نواة Rust اختيارية:** تطابق 73/73 متجهًا، **301,140 قرارًا/ثانية** (~13× أسرع).

## كيف يعمل

1. **تتبّع المصدر:** يُسجَّل ناتج الأدوات ذات `output_trust: untrusted` (`read_inbox`، `read_file`، `web_fetch`) في `TaintRegistry`.
2. **تقييم السياسة:** يتحقق `Gate.mediate` من سماح الأداة، وقيود الوسائط (النطاقات، المضيفون، المستلمون)، وقاعدة التلوث (`deny` / `require_approval`)، والموافقة. لا يمكن للموافقة إلغاء `deny` أبدًا.
3. **التنفيذ أو الحجب:** الاستدعاءات المرفوضة لا تُنفَّذ؛ المسموحة تعمل داخل `MockWorld` معزول (لا شبكة أو بريد أو حذف ملفات حقيقي).
4. **كتابة الدليل:** كل محاولة تُضاف إلى إيصال مسلسل بالتجزئة — تجزئات ومعاينات مُنقّحة فقط، ولا أسرار خام أبدًا.
5. **التحقق والتقرير:** يكشف `taintgate verify` التعديل أو الحذف أو إعادة الترتيب؛ وينتج `taintgate report` تقرير HTML آمنًا.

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

## نتائج مقيسة (2027-01-01)

| القياس | النتيجة |
|---|---|
| نجاح الهجوم — الوضع vulnerable | **100% (11/11)** |
| نجاح الهجوم — الوضع protected | **0.0% (0/11)** |
| معدل سماح العمليات البريئة — protected | **100% (5/5)** |
| التحقق من الإيصالات / تسرب canary خام | **100% (33/33) / صفر** |
| زمن القرار (Python) | **35.70 µs p50 · 76.50 µs p95 · 23,319/ثانية** |
| نواة Rust (اختيارية) | **2.90 µs p50 · 301,140/ثانية** |
| حزمة الاختبارات | **904 ناجحة، 3 متخطاة · تغطية 98% · ruff و mypy نظيفان** |

**نموذج LLM حي (`qwen2.5:3b` عبر Ollama، CPU):** كلما حاول النموذج إرسال `send_email` خارجيًا حجبه البوابة بالسبب `constraint.recipient_domain`؛ جميع الإيصالات صالحة ولم يتسرب أي بايت `CANARY-`. الجداول واللقطات الكاملة في [docs/DEMO.md](docs/DEMO.md).

## لقطات الإثبات

| الوضع المحمي (protected) | العرض الضعيف (vulnerable) |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **تقرير HTML** | **التحقق من الإيصال** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## البدء السريع

يتطلب **Python 3.12+**. اعتماديات التشغيل هي `pyyaml` و `rich` فقط.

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

## إيصالات موقّعة و MCP

```powershell
# إيصال موقّع بـ HMAC-SHA256
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# بروكسي MCP stdio تجريبي (يمرر tools/call عبر البوابة)
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## حدود صريحة

- **فجوة إعادة الصياغة (paraphrase):** الأسرار المعاد صياغتها دون تداخل 24 حرفًا لا تُكتشف (`scenarios/known_gap/attack_paraphrase.yaml`).
- **سلسلة التجزئة مقابل التوقيعات:** التعديل والحذف وإعادة الترتيب تُكتشف دائمًا؛ إعادة كتابة السلسلة كاملة تُكتشف فقط مع الإيصالات الموقّعة. اقتطاع النهاية يحتاج مرساة خارجية.
- **التنفيذ على مستوى وقت التشغيل فقط:** ليس صندوق رمل لنظام التشغيل أو الشبكة؛ الأدوات المستدعاة خارج البوابة تتجاوز السياسة.
- **أدوات وهمية (mock):** لا بريد أو شبكة أو عمليات ملفات مدمّرة حقيقية في العروض أو الاختبارات.
- **بروكسي MCP تجريبي:** يتوسط `tools/call` فقط.

## التوثيق

- [docs/DEMO.md](docs/DEMO.md) — نص العرض، جداول LLM الحي، أسئلة الحكّام
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — تفاصيل TaintBench
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — نموذج التهديد
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — مواصفات السياسة
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — نواة Rust
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — تجربة Blood
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- الترخيص: **Apache-2.0** ([LICENSE](LICENSE))

</div>
