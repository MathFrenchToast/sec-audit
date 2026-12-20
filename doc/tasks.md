# Plan de réalisation — `sec-audit`

## Objectif
Fournir un outil d'audit de sécurité applicative **clé en main**, exécutable en une commande sur n'importe quel dépôt local (sans installation d'outils sur le poste développeur), produisant en **moins d'1 heure** :
- des artefacts standards (**SARIF 2.1.0**, **SBOM CycloneDX**),
- un jeu de findings compacté et assaini pour le triage LLM (**`findings-compact.json`**),
- un rapport **HTML autonome** (zéro CDN) et **Markdown** consolidant scans déterministes + triage IA + audit logique métier.

## Étapes

- [x] **1. Cadrage & vérifications officielles**
  - Audit des dépôts existants (`sonar_sast`, `AppSecStack`) et de la proposition `sec-audit`.
  - Vérification des CLI/images officielles (Opengrep, `opengrep-rules`, Trivy, Gitleaks).
- [x] **2. Documentation initiale & structure**
  - Rédiger [doc/adr.md](adr.md) avec justifications et sources officielles.
  - Rédiger [doc/tasks.md](tasks.md), [README.md](../README.md), `pyproject.toml`, `.gitignore`, `.dockerignore`.
- [x] **3. Packaging Docker all-in-one & CLI**
  - Créer `Dockerfile` multi-stage (`trivy`, `gitleaks`, binaire `opengrep`, règles sécurité `opengrep-rules` pré-filtrées, base `trivy-db` pré-chargée, runtime Python).
  - Créer `bin/container-entrypoint.sh` (Gitleaks `git`/`dir` avec `--redact`, Trivy `vuln,misconfig,license` SARIF + SBOM CycloneDX, Opengrep SARIF, normalisation & rendu HTML).
  - Créer `bin/sec-audit` (wrapper hôte : build/run Docker en lecture seule `:ro`, option `--offline`, `--update-db`, `--finalize`, `--sonar` documenté).
- [x] **4. Pipeline Python (Normalisation SARIF & Rapport HTML autonome)**
  - Implémenter `src/sec_audit/normalize.py` : lecture SARIF 2.1.0 des 3 scanners (filtrage des suppressions `inSource`), lecture SBOM CycloneDX, extraction de snippets bornés, dédoublonnage, export `findings-compact.json`.
  - Implémenter `src/sec_audit/render_report.py` : génération `audit-report.html` (CSS inline, zéro CDN, filtres JS locaux) et `SUMMARY.md`, avec intégration optionnelle de `TRIAGE.md` et `LOGIC_AUDIT.md` en phase finale (`--final`).
- [x] **5. Skills LLM & règles custom**
  - Rédiger `skills/01-triage-sast.md` (consomme `findings-compact.json` sans secrets bruts, vérifie flux et reachability CVE).
  - Rédiger `skills/02-business-logic.md` (audit hors-SAST : IDOR/BOLA, authz, workflows, race conditions, SSRF).
  - Fournir un modèle de règle custom dans `rulesets/custom/example-security.yaml`.
- [x] **6. Tests & vérification end-to-end**
  - Écrire et exécuter la suite de tests unitaires `tests/test_pipeline.py` (fixtures SARIF + CycloneDX + rendu HTML).
  - Vérifier la syntaxe shell (`bash -n`) et tester le build Docker + exécution réelle sur un dépôt cible.
- [x] **7. Intégration native des CLI LLM headless (`agy`, `claude -p`, `opencode`, `--llm-cmd`)**
  - Créer `src/sec_audit/llm_runner.py` avec adaptateurs lecture seule + capture `stdout` -> `TRIAGE.md` / `LOGIC_AUDIT.md`.
  - Exposer `--llm`, `--llm-cmd`, `--llm-model`, `--llm-effort`, `--llm-timeout`, `--llm-only`, `--dry-run-llm` dans `bin/sec-audit` avec consolidation finale automatique.
  - Documenter dans `doc/adr.md` (ADR-007) et `README.md`, et couvrir par tests unitaires.
- [x] **8. Efficacité temps/tokens, exclusions homogènes, métriques LLM et reprise `--resume`**
  - Exclusions par défaut (Trivy, Opengrep, Gitleaks `dir`) + support `.sec-auditignore`.
  - Budget d'exploration borné et exclusions explicites dans `skills/02-business-logic.md`.
  - Persistance des tokens/durées/coûts dans `llm-metrics.json` (`agy` + `claude -p --output-format json`) + rendu dans `AUDIT_REPORT.html`/`.md`.
  - Reprise `--resume` (par phase + intra-phase `agy --conversation` / `claude --resume`) et `--finalize` tolérant.
- [x] **9. DAST optionnel OWASP ZAP (`--dast-url`, `--dast-api`)**
  - Orchestration Docker `ghcr.io/zaproxy/zaproxy:stable` (`zap-baseline.py` et `zap-api-scan.py`) dans `bin/sec-audit` avec support `localhost` (`--network host`).
  - Parsing du format JSON ZAP (`-J`) dans `normalize.py` et affichage `DAST (ZAP)` dans `render_report.py`.
  - Documentation (`README.md`, ADR-010) et tests unitaires.
- [x] **10. Opengrep intra/inter-fichiers & Base vivante SQLite + JSON (`issue_db.py`)**
  - Activation de `--taint-intrafile --enable-interfile --interfile-timeout=180` dans `bin/container-entrypoint.sh`.
  - Création de `src/sec_audit/issue_db.py` (`sec-audit.db` + `issues-state.json`, empreintes résilientes, hashs multi-fichiers, `NEW`/`OPEN`/`REOPENED`/`NEEDS_RECHECK`/`FIXED`/`FALSE_POSITIVE`/`ACCEPTED_RISK`).
  - Câblage `--db`, `--full`, `sec-audit issues list|set`, prompts incrémentaux LLM et bandeau Delta HTML/MD.
  - Documentation (`README.md`, ADR-011) et tests unitaires + E2E.
- [x] **11. Règles SAST CWE-532, respect `.gitignore` par défaut et boucle Triage → BDD → HTML**
  - Ruleset `rulesets/custom/logging-sensitive-data.yaml` (6 règles CWE-532 JS/TS/Python/PHP) + point CWE-532 en Phase 3.
  - Respect de `.gitignore` par défaut (Opengrep y compris sous-modules, Trivy, Gitleaks `dir`, `issue_db.py`) + opt-out `--no-gitignore`.
  - Boucle `apply-triage` (`TRIAGE.md` → `sec-audit.db` → `AUDIT_REPORT.html`) distinguant faux positifs purs (masquables) et actions d'hygiène/purge recommandées (toujours visibles).
- [x] **12. Fiabilisation du gate CI & durcissement sécurité (Lot 1 : P0-1 à P0-8 + Licence MIT)**
  - `LICENSE` MIT ajoutée.
  - P0-7 : drainage asynchrone `stderr`, watchdog `threading.Timer` et terminaison par groupe de processus (`os.killpg`) dans `llm_runner.py`.
  - P0-1 : métadonnées `run_id` sur `TRIAGE.md`/`LOGIC_AUDIT.md`, mappage par `fingerprint`, archivage dans `.audit-report/previous/`, garde `--resume`.
  - P0-8 : déblocage `NEEDS_RECHECK -> OPEN`, tokenisation `is_core_security_path()`, validation ISO stricte `--expires`, fallback Docker `finalize` exécutant `apply-triage`, création automatique de `.audit-report/.gitignore`.
  - P0-5 : extension de la détection `secret` (CWE-798/259/321 et motifs `password`/`token`/`hardcoded`) et rédaction systématique `redact_snippet()`.
  - P0-2 : purge `rm -f`, `scan-manifest.json`, extraction `files_in_error` Opengrep, module pur `sec_audit.gate` (`--fail-on`, `gate.json`), `--allow-scanner-failure`, `--require-llm` et codes de sortie `0/1/2/3/4/130`.
  - P0-3 : `LLM_FALSE_POSITIVE` conservé actif (suggestion), validation déterministe de `evidence`, règle custom `prompt-injection-comments.yaml` (CWE-1427).
  - P0-4 : durcissement `claude` (`--restricted`, `--strict-mcp-config`, `--settings`, `--add-dir`), liste blanche `agy` + refus `read_file` secrets, retrait d'`opencode` de `--llm auto`.
  - P0-6 : épinglage `@sha256:` de toutes les images Docker (`trivy`, `gitleaks`, `python`, `zaproxy`), vérification `sha256sum -c` sur Opengrep `v2.2.0` et SHA de commit `opengrep-rules`.
