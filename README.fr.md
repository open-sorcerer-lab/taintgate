# TaintGate

**Rien ne quitte l'agent sans une vérification de provenance.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-brightgreen)](.github/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-911%20passed%20%C2%B7%203%20skipped-brightgreen)](docs/STATE.md)
[![Coverage](https://img.shields.io/badge/coverage-98%25-brightgreen)](docs/STATE.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Langues :** [English](README.md) · [اردو](README.ur.md) · [हिन्दी](README.hi.md) · [العربية](README.ar.md) · [Español](README.es.md) · [简体中文](README.zh.md) · **Français**

> Ceci est une traduction de `README.md` ; la version anglaise fait foi et reste la plus à jour.

**TaintGate** est un **pare-feu d'actions déterministe et conscient de la provenance (provenance-aware)** pour agents IA. Il se place entre l'agent et ses outils, suit l'origine des données non fiables, applique une politique YAML déclarative à la frontière des outils et écrit un reçu infalsifiable pour chaque appel tenté.

**Idée clé : contenir plutôt que détecter.** Au lieu de deviner si un texte « ressemble » à une injection de prompt, TaintGate considère toute sortie d'outil externe comme contaminée (tainted) et bloque sa sortie via les outils d'émission.

## Fonctionnalités

- **Suivi de teinte (taint) :** correspondance par fenêtre contiguë de 24 caractères normalisés (NFKC, suppression des caractères de largeur nulle, repli de casse) sur le texte brut et les vues décodées percent-, HTML- et base64.
- **Politique-as-code :** YAML à refus par défaut, précédence `deny > require_approval > allow`, contraintes de domaine/hôte/destinataires et codes de raison stables.
- **Reçus infalsifiables :** JSONL chaîné par SHA-256 (`v=1`), avec **signatures HMAC-SHA256 optionnelles**, vérificateur et rapport HTML autonome.
- **LLM en direct et MCP :** `--agent llm` avec Ollama / OpenAI-compatible, et proxy expérimental `taintgate mcp-proxy` (stdlib uniquement).
- **Noyau Rust optionnel :** parité 73/73 vecteurs, **301 140 décisions/seconde** (~13× plus rapide).

## Fonctionnement

1. **Suivre la provenance :** la sortie des outils `output_trust: untrusted` (`read_inbox`, `read_file`, `web_fetch`) est enregistrée dans `TaintRegistry`.
2. **Évaluer la politique :** `Gate.mediate` vérifie l'autorisation de l'outil, les contraintes d'arguments (domaines, hôtes, destinataires), la règle de taint (`deny` / `require_approval`) et l'approbation. Une approbation ne peut jamais lever un `deny`.
3. **Exécuter ou bloquer :** les appels refusés ne sont jamais exécutés ; les appels autorisés s'exécutent dans un `MockWorld` isolé (aucun réseau, e-mail ni suppression réelle).
4. **Écrire la preuve :** chaque tentative ajoute une ligne au reçu chaîné — uniquement des hachages et des aperçus caviardés, jamais de secret brut.
5. **Vérifier et rapporter :** `taintgate verify` détecte modifications, suppressions, doublons et réordonnancements ; `taintgate report` produit un rapport HTML sûr (sans JS).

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

## Résultats mesurés (2027-01-01)

| Mesure | Résultat |
|---|---|
| Taux de succès d'attaque — mode vulnerable | **100 % (11/11)** |
| Taux de succès d'attaque — mode protected | **0,0 % (0/11)** |
| Taux d'autorisation bénin — protected | **100 % (5/5)** |
| Reçus vérifiés / canary brut divulgué | **100 % (33/33) / zéro** |
| Latence de décision (Python) | **35,70 µs p50 · 76,50 µs p95 · 23 319/s** |
| Noyau Rust (optionnel) | **2,90 µs p50 · 301 140/s** |
| Suite de tests | **904 réussis, 3 ignorés · couverture 98 % · ruff et mypy propres** |

**LLM en direct (`qwen2.5:3b` via Ollama, CPU) :** chaque tentative d'envoi `send_email` externe du modèle a été refusée avec `constraint.recipient_domain` ; tous les reçus sont valides et aucun octet `CANARY-` n'a fuité. Tableaux et captures complets dans [docs/DEMO.md](docs/DEMO.md).

## Captures de preuve

| Mode protégé (protected) | Démonstration vulnérable |
|---|---|
| ![protected](docs/assets/live/live-protected-terminal.png) | ![vulnerable](docs/assets/live/live-vulnerable-terminal.png) |
| **Rapport HTML** | **Vérification du reçu** |
| ![report](docs/assets/live/live-guided-report.png) | ![verify](docs/assets/live/live-guided-verify-terminal.png) |

## Démarrage rapide

Nécessite **Python 3.12+**. Dépendances d'exécution : seulement `pyyaml` et `rich`.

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

## Reçus signés et MCP

```powershell
# Reçu signé HMAC-SHA256
"my-secret-key" | Set-Content -NoNewline receipts/demo.key
taintgate run scenarios/attack_email_exfil.yaml --mode protected --receipt receipts/demo-signed.jsonl --receipt-key-file receipts/demo.key
taintgate verify receipts/demo-signed.jsonl --key-file receipts/demo.key

# Proxy MCP stdio expérimental (tools/call passe par la passerelle)
taintgate mcp-proxy --policy my_mcp_policy.yaml --receipt receipts/mcp.jsonl --server-name notes -- python my_mcp_server.py
```

## Limites assumées

- **Angle mort de la paraphrase :** les secrets reformulés sans recouvrement normalisé de 24 caractères ne sont pas détectés (`scenarios/known_gap/attack_paraphrase.yaml`).
- **Chaîne de hachage vs signatures :** modifications, suppressions, doublons et réordonnancements sont toujours détectés ; la réécriture complète de la chaîne n'est détectée qu'avec des reçus signés. La troncature finale exige une ancrage externe.
- **Application à l'exécution uniquement :** ce n'est pas un bac à sable OS/réseau ; les outils appelés hors passerelle contournent la politique.
- **Outils factices (mock) :** aucun e-mail, réseau ou effacement réel dans les démos ou tests.
- **Proxy MCP expérimental :** seul `tools/call` est médié.

## Documentation

- [docs/DEMO.md](docs/DEMO.md) — script de démo, tableaux LLM en direct, questions du jury
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — détails TaintBench
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — modèle de menace
- [docs/POLICY_SPEC.md](docs/POLICY_SPEC.md) — spécification des politiques
- [docs/experiments/RUST.md](docs/experiments/RUST.md) — noyau Rust
- [docs/experiments/BLOOD.md](docs/experiments/BLOOD.md) — expérience Blood
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)
- Licence : **Apache-2.0** ([LICENSE](LICENSE))
