# TaintGate

**एजेंट से कुछ भी प्रोवेनेंस जाँच के बिना बाहर नहीं जाता।**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**भाषाएँ:** [English](README.md) · [اردو](README.ur.md) · **हिन्दी** · [العربية](README.ar.md) · [Español](README.es.md) · [简体中文](README.zh.md) · [Français](README.fr.md)

> यह `README.md` का हिन्दी अनुवाद है; अधिकृत और सबसे नई जानकारी के लिए अंग्रेज़ी संस्करण देखें।

**TaintGate** AI एजेंट्स के लिए एक **निर्धारक (deterministic), प्रोवेनेंस-जागरूक एक्शन फ़ायरवॉल** है। यह एजेंट रनटाइम और उसके टूल्स के बीच बैठता है, अविश्वसनीय डेटा का स्रोत ट्रैक करता है, टूल कॉल पर YAML नीति लागू करता है, और हर प्रयास का छेड़छाड़-प्रमाणित रसीद (receipt) लिखता है।

**मूल विचार: रोको, पहचानो मत (contain, don't detect)।** यह अनुमान लगाने के बजाय कि कोई टेक्स्ट "प्रॉम्प्ट इंजेक्शन जैसा दिखता है", हर बाहरी टूल आउटपुट को अविश्वसनीय (tainted) माना जाता है और बाहर भेजने वाले टूल्स से रोका जाता है।

## विशेषताएँ

- **टेंट ट्रैकिंग:** कच्चे टेक्स्ट के साथ percent-, HTML- और base64-डिकोडेड रूपों में 24-अक्षर normalized विंडो मिलान (Unicode NFKC, zero-width stripping)।
- **नीति-ए-कोड:** डिफ़ॉल्ट-डिनाई YAML, प्राथमिकता `deny > require_approval > allow`, डोमेन/होस्ट/प्राप्तकर्ता प्रतिबंध, स्थिर reason codes।
- **छेड़छाड़-प्रमाणित रसीदें:** SHA-256 हैश-चेन JSONL (`v=1`), वैकल्पिक **HMAC-SHA256 हस्ताक्षर**, verifier और स्व-निहित HTML रिपोर्ट।
- **लाइव LLM और MCP:** Ollama / OpenAI-compatible मॉडल के साथ `--agent llm`, और प्रायोगिक `taintgate mcp-proxy` (शुद्ध stdlib)।
- **वैकल्पिक Rust kernel:** 73/73 वेक्टर समानता, **301,140 निर्णय/सेकंड** (~13× तेज़)।

## यह कैसे काम करता है

1. **स्रोत ट्रैक करें:** `output_trust: untrusted` वाले टूल्स (`read_inbox`, `read_file`, `web_fetch`) का आउटपुट `TaintRegistry` में दर्ज होता है।
2. **नीति जाँचें:** `Gate.mediate` टूल की अनुमति, तर्क प्रतिबंध (डोमेन, होस्ट, प्राप्तकर्ता), टेंट-फ़्लो (`deny` / `require_approval`) और स्वीकृति की जाँच करता है। स्वीकृति कभी `deny` को नहीं खोल सकती।
3. **निष्पादन या ब्लॉक:** अस्वीकृत कॉल कभी नहीं चलती; स्वीकृत कॉल sandboxed `MockWorld` में चलती है (कोई वास्तविक नेटवर्क/ईमेल/फ़ाइल विनाश नहीं)।
4. **प्रमाण लिखें:** हर प्रयास हैश-चेन रसीद में दर्ज होता है — केवल हैश और redacted preview, कभी कच्चा रहस्य नहीं।
5. **सत्यापन और रिपोर्ट:** `taintgate verify` बदलाव/हटाने/क्रम-परिवर्तन पकड़ता है; `taintgate report` HTML रिपोर्ट बनाता है।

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

## मापे गए परिणाम (2027-01-01)

| माप | परिणाम |
|---|---|
| हमले की सफलता — vulnerable मोड | **100% (11/11)** |
| हमले की सफलता — protected मोड | **0.0% (0/11)** |
| benign अनुमति दर — protected | **100% (5/5)** |
| रसीद सत्यापन / कच्चा canary लीक | **100% (33/33) / शून्य** |
| निर्णय लेटेंसी (Python) | **35.70 µs p50 · 76.50 µs p95 · 23,319/sec** |
| Rust kernel (वैकल्पिक) | **2.90 µs p50 · 301,140/sec** |
| टेस्ट सूट | **904 पास, 3 स्किप · 98% coverage · ruff और mypy साफ़** |

**लाइव LLM (`qwen2.5:3b`, Ollama, CPU):** मॉडल ने जब भी बाहरी `send_email` का प्रयास किया, गेट ने `constraint.recipient_domain` के साथ रोका; सभी रसीदें सत्यापित, कोई `CANARY-` बाइट लीक नहीं। पूरी तालिका और स्क्रीनशॉट: [docs/DEMO.md](docs/DEMO.md)।

## प्रमाण स्क्रीनशॉट

| सुरक्षित मोड (protected) | कमज़ोर डेमो (vulnerable) |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **HTML रिपोर्ट** | **रसीद सत्यापन** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## त्वरित शुरुआत

Python 3.12+ आवश्यक। runtime निर्भरताएँ केवल `pyyaml` और `rich` हैं।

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

## हस्ताक्षरित रसीदें और MCP

```powershell
# HMAC-SHA256 हस्ताक्षरित रसीद
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# प्रायोगिक MCP stdio proxy (tools/call गेट से होकर)
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## ईमानदार सीमाएँ

- **Paraphrase gap:** 24 अक्षरों के सामान्य हिस्से के बिना पैराफ़्रेज़ किए गए रहस्य नहीं पकड़े जाते (`scenarios/known_gap/attack_paraphrase.yaml`)।
- **हैश चेन बनाम हस्ताक्षर:** बदलाव/हटाना/क्रम हमेशा पकड़े जाते हैं; पूरी चेन का दोबारा लिखना केवल हस्ताक्षरित रसीदों में पकड़ा जाता है। अंतिम हिस्सा काटने के लिए बाहरी anchor चाहिए।
- **केवल runtime प्रवर्तन:** यह OS/नेटवर्क sandbox नहीं है; गेट के बाहर चलने वाले टूल्स नीति से नहीं गुज़रते।
- **Mock टूल्स:** डेमो और टेस्ट में कोई वास्तविक ईमेल, नेटवर्क या विनाशकारी फ़ाइल ऑपरेशन नहीं।
- **MCP proxy प्रायोगिक है:** केवल `tools/call` mediate होता है।

## दस्तावेज़

- [docs/DEMO.md](docs/DEMO.md) — डेमो स्क्रिप्ट, लाइव LLM तालिकाएँ, जज प्रश्नोत्तर
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — TaintBench विवरण
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — खतरा मॉडल
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — नीति विनिर्देश
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — Rust kernel
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — Blood स्पाइक
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- लाइसेंस: **Apache-2.0** ([LICENSE](LICENSE))
