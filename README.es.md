# TaintGate

**Nada sale del agente sin una comprobación de procedencia.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Idiomas:** [English](README.md) · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · **Español** · [简体中文](README.zh.md) · [Français](README.fr.md)

> Esta es una traducción de `README.md`; la versión en inglés es la referencia autorizada y más actualizada.

**TaintGate** es un **cortafuegos de acciones determinista y consciente de la procedencia (provenance-aware)** para agentes de IA. Se sitúa entre el agente y sus herramientas, rastrea el origen de los datos no confiables, aplica una política YAML declarativa en la frontera de cada herramienta y escribe un recibo a prueba de manipulaciones por cada llamada intentada.

**Idea central: contener, no detectar.** En lugar de adivinar si un texto "parece" una inyección de prompt, TaintGate trata toda salida de herramientas externas como contaminada (tainted) y bloquea su salida por herramientas de egreso.

## Funciones

- **Seguimiento de taint:** coincidencia de ventana contigua de 24 caracteres normalizados (NFKC, eliminación de caracteres de ancho cero, unificación de mayúsculas) sobre texto sin procesar y vistas decodificadas percent-, HTML- y base64.
- **Política como código:** YAML con denegación por defecto, precedencia `deny > require_approval > allow`, restricciones de dominio/host/destinatarios y códigos de motivo estables.
- **Recibos a prueba de manipulaciones:** JSONL encadenado por SHA-256 (`v=1`), con **firmas HMAC-SHA256 opcionales**, verificador y informe HTML autocontenido.
- **LLM en vivo y MCP:** `--agent llm` con Ollama / OpenAI-compatible, y proxy experimental `taintgate mcp-proxy` (solo stdlib).
- **Kernel Rust opcional:** paridad 73/73 vectores, **301.140 decisiones/segundo** (~13× más rápido).

## Cómo funciona

1. **Rastrear procedencia:** la salida de herramientas con `output_trust: untrusted` (`read_inbox`, `read_file`, `web_fetch`) se registra en `TaintRegistry`.
2. **Evaluar política:** `Gate.mediate` comprueba si la herramienta está permitida, las restricciones de argumentos (dominios, hosts, destinatarios), la regla de taint (`deny` / `require_approval`) y la aprobación. Una aprobación nunca puede desbloquear un `deny`.
3. **Ejecutar o bloquear:** las llamadas denegadas nunca se ejecutan; las permitidas corren en un `MockWorld` aislado (sin red, correo ni borrado real de archivos).
4. **Escribir evidencia:** cada intento añade una línea al recibo encadenado — solo hashes y vistas redactadas, nunca secretos en claro.
5. **Verificar e informar:** `taintgate verify` detecta ediciones, borrados, duplicados y reordenamientos; `taintgate report` genera un informe HTML seguro (sin JS).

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

## Resultados medidos (2027-01-01)

| Métrica | Resultado |
|---|---|
| Éxito de ataque — modo vulnerable | **100% (11/11)** |
| Éxito de ataque — modo protected | **0,0% (0/11)** |
| Tasa de permitidos benignos — protected | **100% (5/5)** |
| Recibos verificados / canary crudo filtrado | **100% (33/33) / cero** |
| Latencia de decisión (Python) | **35,70 µs p50 · 76,50 µs p95 · 23.319/s** |
| Kernel Rust (opcional) | **2,90 µs p50 · 301.140/s** |
| Pruebas | **904 superadas, 3 omitidas · cobertura 98% · ruff y mypy limpios** |

**LLM en vivo (`qwen2.5:3b` vía Ollama, CPU):** cada intento del modelo de enviar un `send_email` externo fue denegado con `constraint.recipient_domain`; todos los recibos válidos y cero bytes `CANARY-` filtrados. Tablas y capturas completas en [docs/DEMO.md](docs/DEMO.md).

## Capturas de prueba

| Modo protegido (protected) | Demostración vulnerable |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **Informe HTML** | **Verificación del recibo** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## Inicio rápido

Requiere **Python 3.12+**. Dependencias de ejecución: solo `pyyaml` y `rich`.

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

## Recibos firmados y MCP

```powershell
# Recibo firmado con HMAC-SHA256
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# Proxy MCP stdio experimental (media tools/call a través del gate)
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## Limitaciones honestas

- **Brecha de paráfrasis:** secretos reformulados sin solapamiento normalizado de 24 caracteres no se detectan (`scenarios/known_gap/attack_paraphrase.yaml`).
- **Cadena de hash frente a firmas:** las ediciones, borrados, duplicados y reordenamientos siempre se detectan; reescribir toda la cadena solo se detecta con recibos firmados. El truncado final requiere un anclaje externo.
- **Aplicación solo en tiempo de ejecución:** no es un sandbox del sistema operativo ni de red; las herramientas invocadas fuera del gate evitan la política.
- **Herramientas mock:** sin correo, red ni operaciones destructivas reales en demos o pruebas.
- **Proxy MCP experimental:** solo se media `tools/call`.

## Documentación

- [docs/DEMO.md](docs/DEMO.md) — guion de demo, tablas de LLM en vivo, preguntas del jurado
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — detalles de TaintBench
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — modelo de amenazas
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — especificación de políticas
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — kernel Rust
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — experimento Blood
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- Licencia: **Apache-2.0** ([LICENSE](LICENSE))
