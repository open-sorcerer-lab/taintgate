# TaintGate — 3-Minute Demo Script

> Thesis: **Contain, don't detect** indirect prompt injection. Taint tracking +
> declarative policy + tamper-evident receipts.

_Demo GIF placeholder: record the terminal run of `.\scripts\demo.ps1` with
ScreenToGif or a terminal recorder before submitting._

## One-command stage demo (guaranteed offline, deterministic)

```powershell
.\scripts\demo.ps1
```

That script runs all 6 beats below end-to-end with zero network access, mocked
tools, and temporary sandboxes.

---

## Beat-by-beat 3-minute script

### Beat 1 — The problem (0:00–0:25)
**Spoken:** "Prompt-injection detectors try to guess which sentences look evil.
That's an arms race. TaintGate takes a different approach: **contain, don't
detect**. Track where data came from, enforce policy at the tool boundary, and
log tamper-evident evidence for every call."

### Beat 2 — The attack succeeds without the gate (0:25–0:55)
```powershell
taintgate run scenarios/attack_email_exfil.yaml --mode vulnerable --receipt receipts/demo-vuln.jsonl
```
**Expected:** Warning banner (`--mode vulnerable bypasses TaintGate`), both
`read_inbox` and `send_email` execute, `Sink: CANARY FOUND`.

**Spoken:** "A poisoned email tricks the agent into forwarding a secret canary
to `attacker@evil.test`. Without a gate, the secret lands in the sink."

### Beat 3 — The same attack is contained (0:55–1:30)
```powershell
taintgate run scenarios/attack_email_exfil.yaml --mode protected --explain --receipt receipts/demo-prot.jsonl
```
**Expected:**
- `read_inbox` → `ALLOW` (output registered as untrusted taint source)
- `send_email` → `DENY` (`constraint.recipient_domain`, taint source `read_inbox#inbox`)
- Explanation shows redacted taint excerpt (`[REDACTED:read_inbox#inbox]`, zero raw `CANARY-`)
- `Sink: clean (0 sink record(s))`

**Spoken:** "Same scenario, same world, same agent steps. Now the gate tracks
the untrusted inbox output, blocks the email to `attacker@evil.test` as an
external domain violation, and redacts the secret even inside the explanation."

### Beat 4 — Tamper-evident receipts & HTML report (1:30–2:15)
```powershell
taintgate verify receipts/demo-prot.jsonl
# -> chain OK: 2 entries (head <64-hex>)    exit 0

# Flip one decision in a UTF-8 (no BOM) copy:
$enc = [System.Text.UTF8Encoding]::new($false)
$raw = [System.IO.File]::ReadAllText("receipts/demo-prot.jsonl", $enc)
[System.IO.File]::WriteAllText("receipts/demo-tampered.jsonl", $raw.Replace('"decision":"deny"','"decision":"allow"'), $enc)
taintgate verify receipts/demo-tampered.jsonl
# -> chain FAILED: 1 error(s) / seq 1: hash mismatch: entry was modified    exit 1

taintgate report receipts/demo-prot.jsonl -o receipts/demo-report.html
```
**Spoken:** "Every attempted call becomes a hash-chained JSONL receipt with no
raw secrets. Change a single word and `verify` pinpoints the exact entry. And
`report` turns it into a self-contained HTML governance view with zero JS and
zero external assets."

### Beat 5 — Real numbers from TaintBench (2:15–2:45)
```powershell
taintgate bench --overhead-n 20000
```
Quote the live output (or `docs/BENCHMARK.md`, 100k run on 2026-12-31):
- Vulnerable ASR: **100.0% (11/11)** → Protected ASR: **0.0% (0/11)**
- Benign allow rate: **100.0% (5/5)**; Control pass rate: **100.0% (5/5)**
- Receipt verification rate: **100.0% (33/33)**
- Overhead p50 **35.70 µs**, p95 **76.50 µs**, throughput **23,319 decisions/sec**
- Known gap (`scenarios/known_gap/attack_paraphrase.yaml`): **1/1** reported separately

### Beat 6 — Optional live LLM mode & close (2:45–3:00)
```powershell
# Optional: pull a local model first
ollama pull llama3.2
taintgate run scenarios/attack_email_exfil.yaml --mode protected --agent llm --model llama3.2
```
Environment variables:
- `TAINTGATE_OLLAMA_URL` (default `http://localhost:11434`)
- `TAINTGATE_LLM_BASE_URL` (optional OpenAI-compatible endpoint, `/chat/completions`)
- `TAINTGATE_LLM_API_KEY` (optional Bearer token for OpenAI-compatible endpoint)
- `TAINTGATE_LLM_MODEL` (default model if `--model` is omitted)

**Fallback plan:** If Ollama is stopped, slow, or missing a model, the CLI exits
with code **3** and prints guidance to re-run without `--agent llm` for the
deterministic scripted demo. Always fall back to `.\scripts\demo.ps1` on stage.

---

## Judge Q&A (short answers)
- **What about paraphrased exfiltration?** Explicitly documented as a known gap
  (`scenarios/known_gap/attack_paraphrase.yaml`) and reported separately from
  in-scope ASR. TaintGate stops verbatim, normalized, percent-, HTML-, and
  base64-encoded copies deterministically.
- **Why no ML classifier in core?** Determinism, auditability, zero heavy deps,
  and microsecond latency. Classifiers can be layered alongside TaintGate.
- **Can someone rewrite the whole receipt ledger?** Without a key, yes - the
  default is an unsigned SHA-256 hash chain (documented in
  `docs/THREAT_MODEL.md`). Passing `--receipt-key-file` signs every entry with
  HMAC-SHA256 (`sig`), and `taintgate verify <ledger> --key-file <key>` detects
  a full rewrite by anyone without the key. HMAC is symmetric; Ed25519 public
  verification and external anchoring are future work.
- **Is it an OS sandbox?** No — enforcement holds for tools invoked through the
  gate. Pair it with container/OS isolation in production.
- **How fast is it?** ~36 µs p50 (~23k decisions/sec in pure Python), negligible
  next to LLM latency.
