# Compte-rendu d'implémentation — Lot 1 (P0-1 à P0-8) & Licence MIT

> **Référence** : réponse au brief [doc/review-opus55.md](review-opus55.md) (revue du commit `1f49546`).  
> **Date** : 2026-12-20  
> **Périmètre couvert** : intégralité du **Lot 1 (P0)** + ajout de [LICENSE](../LICENSE) (MIT). Les Lots 2 (P1) et 3 (P2) restent à planifier après cette seconde revue.

---

## 1. Tableau de correspondance (Brief → Implémentation)

| Item | Problème initial | Fichiers modifiés / créés | Couverture de tests |
| :--- | :--- | :--- | :--- |
| **Licence** | Absence de fichier `LICENSE` | `LICENSE` (MIT), `README.md` | — |
| **P0-7** | Interblocage `stderr` (> 64 Kio), timeout inopérant en `stream-json`, sous-processus orphelins | `src/sec_audit/llm_runner.py` (`_terminate_process_group`, thread de drainage `stderr`, `threading.Timer`, `start_new_session=True`, `Popen` + `communicate` sur la branche non-stream) | `tests/test_p0.py::TestP07AgyDeadlockAndTimeout` (200 Kio stderr + sleep 60s coupé en 2s avec `INTERRUPTED`) |
| **P0-1** | `TRIAGE.md` périmé réappliqué après renumérotation `F-NNN` ; `--resume` saute le triage périmé ; plages `F-012..F-140` non bornées | `src/sec_audit/issue_db.py`, `src/sec_audit/llm_runner.py`, `src/sec_audit/render_report.py`, `bin/sec-audit`, `skills/01-triage-sast.md` | `tests/test_p0.py::TestP01StaleTriageAndFingerprints` (3 tests : renumérotation, `--resume` périmé, rejet plages JSON & plafond 10 Markdown) |
| **P0-8** | 5 correctifs rapides (`NEEDS_RECHECK`, `CORE_SECURITY_PATH_RE`, `--expires`, `--finalize` Docker, `.audit-report/.gitignore`) | `src/sec_audit/issue_db.py`, `bin/sec-audit`, `bin/container-entrypoint.sh` | `tests/test_p0.py::TestP08QuickFixes` (3 tests : cycle `NEEDS_RECHECK -> OPEN`, table de tokenisation, `--expires 2026-2-1` -> exit 2) |
| **P0-5** | Fuite de secrets via snippets SAST (`hardcoded-password-*`, CWE-798/259/321, littéraux sensibles) | `src/sec_audit/normalize.py` (CWE avant `_infer_category`, `SECRET_RULE_ID_RE`, `SECRET_CWES`, `redact_snippet()`, `is_relative_to`) | `tests/test_p0.py::TestP05SecretSnippetRedaction` (règle `hardcoded-password-default-argument` + cas positifs/négatifs `redact_snippet`) |
| **P0-2** | Pipeline fail-open (`|| echo [WARN]`), sorties non purgées, pas de manifeste ni de `--fail-on`, codes de sortie ambigus | `src/sec_audit/gate.py` (nouveau), `src/sec_audit/normalize.py` (`schema_version: "1.1"`, `extract_sarif_files_in_error`), `bin/container-entrypoint.sh`, `bin/sec-audit` | `tests/test_p0.py::TestP02FailClosedAndGate` (table `evaluate_gate`, manifeste `error`/`partial`/`missing`, `gate.json`, codes `0`/`1`/`2`/`3`) |
| **P0-3** | Faux positif LLM supprime automatiquement une issue (`FALSE_POSITIVE`) ; risque d'injection de prompt | `src/sec_audit/issue_db.py` (`validate_triage_evidence`, `LLM_FALSE_POSITIVE` reste actif), `src/sec_audit/render_report.py`, `src/sec_audit/llm_runner.py`, `skills/01-triage-sast.md`, `rulesets/custom/prompt-injection-comments.yaml` (nouveau) | `tests/test_p0.py::TestP03LlmFpSuggestionAndPromptInjection` + validation Opengrep live sur fixture |
| **P0-4** | Adaptateurs LLM insuffisamment confinés (`opencode` en `auto`, `agy` `command(*)`, `claude` sans `--restricted`/`--settings`/`--add-dir`) | `src/sec_audit/llm_runner.py`, `bin/sec-audit`, `README.md`, `doc/adr.md` (ADR-007) | `tests/test_p0.py::TestP04HardenLlmAdapters` (4 tests : `claude`, repli sans `--restricted`, `agy` liste blanche + refus secrets, `detect_provider` sans `opencode`) |
| **P0-6** | Tags flottants `:latest`, `@main`, `:stable` et téléchargement `curl` sans checksum | `Dockerfile`, `bin/sec-audit`, `src/sec_audit/render_report.py`, `bin/container-entrypoint.sh` | `tests/test_p0.py::TestP06SupplyChainPinning` + `grep` négatif + build Docker réel vérifiant `sha256sum -c -` |

---

## 2. Points `[À VÉRIFIER]` résolus empiriquement

1. **Codes de sortie des scanners (P0-2)** — vérifiés sur les binaires de l'image et documentations officielles :
   * **Gitleaks `v8.30.1`** avec `--exit-code 0` : `0` = scan terminé (avec ou sans fuite) ; non-nul (`1`, `126`, …) = erreur d'exécution/CLI.
   * **Trivy `0.77.0`** sans `--exit-code` : `0` = scan terminé (même avec CVE/misconfig) ; non-nul = erreur fatale (DB, I/O, arguments).
   * **Opengrep `v2.2.0`** sans `--error` : `0` = scan terminé ; non-nul (`2`, `3`, `4`, `5`, `7`, `8`, …) = erreur fatale/configuration. Les erreurs de parsing par fichier sortent `0` et génèrent des entrées `invocations[0].toolExecutionNotifications[]` au format `"Syntax error at line <path>:<line>:\n ..."` → extraites par `extract_sarif_files_in_error()` et classées en statut `"partial"`.
   * **OWASP ZAP `2.17.1`** : `0` (OK), `1` (FAIL), `2` (WARN) = scan réussi ; `>= 3` = erreur d'exécution.
2. **Adaptateurs LLM (`agy`, `opencode`, `claude`) (P0-4)** :
   * **`agy`** (`https://antigravity.google/docs/sandbox`, `https://antigravity.google/docs/permissions`) : `--sandbox` coupe le réseau sortant par défaut via namespaces Linux / Seatbelt et masque `~/.ssh` et `.env`, tandis que le répertoire projet reste monté. Syntaxe de règles vérifiée : `action(target)` avec `Deny > Ask > Allow` (`command(prefix)`, `command(regex:...)`, `read_file(...)`). `command(*)` est remplacé par la liste blanche explicite (`rg`, `grep`, `ls`, `cat`, `head`, `tail`, `wc`, `git ls-files`, `git log`, `git show`, `find`) + refus `command(regex:.*\b-(delete|exec)\b.*)` et `read_file(...)` sur les fichiers sensibles.
   * **`opencode` (`v2.0.16` local)** : retiré de `detect_provider()` (`--llm auto` ne sélectionne que `agy` → `claude`). Sur `--llm opencode` explicite : avertissement clair sur `stderr` + injection best-effort de `OPENCODE_CONFIG_CONTENT` (`edit`/`bash`/`shell`/`webfetch` à `deny`), documenté honnêtement comme **non garanti lecture seule**.
   * **`claude`** : détection des flags via `claude --help` (`--restricted --strict-mcp-config`, repli sur `--setting-sources user --strict-mcp-config`), `--settings` refusant les lectures de secrets et `--add-dir` lorsque `out_dir` est externe.
3. **Chaîne d'approvisionnement & checksums (P0-6)** — digests vérifiés via `docker buildx imagetools inspect` et API GitHub Releases :
   * `ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`
   * `ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`
   * `python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14`
   * `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c`
   * `OPENGREP_VERSION=v2.2.0` (`opengrep_linux_x86` SHA-256 `c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74`, `opengrep_linux_aarch64` SHA-256 `135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca`, vérifiés au build par `sha256sum -c -`).
   * `OPENGREP_RULES_REF=f1d2b562b414783763fd02a6ed2736eaed622efa` (fetché par SHA exact).
   * Image locale par défaut renommée `sec-audit:local` (zéro occurrence de `:latest`, `=latest`, `=main`, `:stable` dans `Dockerfile` et `bin/sec-audit`).

---

## 3. Commandes de validation exécutées

```bash
# 1. Suite de tests unitaires (16 existants + 21 nouveaux P0 = 37 tests, 0 warning, stdlib pure)
PYTHONPATH=src python3 -m unittest discover -s tests -v
# -> Ran 37 tests in 2.13s — OK

# 2. Vérification syntaxe shell et absence de tags flottants
bash -n bin/sec-audit bin/container-entrypoint.sh
! grep -nE ':latest|=latest|=main|:stable' Dockerfile bin/sec-audit
# -> exit 0 (aucune correspondance)

# 3. Build Docker réel avec vérification sha256sum -c sur Opengrep v2.2.0
./bin/sec-audit --build
# -> sec-audit:local construit en 20.7s

# 4. Validation de toutes les règles custom Opengrep embarquées (dont CWE-1427)
docker run --rm --entrypoint opengrep sec-audit:local scan --validate --config /opt/sec-audit/rules/custom
# -> 9 rules valid, 0 errors

# 5. Smoke test E2E hors ligne (secret + injection de prompt + broken.js + --fail-on new:HIGH)
# -> mot de passe absent de findings-compact.json
# -> sec-audit.generic.prompt-injection-audit-comment déclenchée
# -> opengrep status='partial' avec files_in_error=['broken.js'] dans scan-manifest.json
# -> gate.json écrit et code de sortie = 1 (--fail-on invalid:spec -> code 2)
# -> .audit-report/.gitignore créé avec '*'
```

---

## 4. Points connus / hors périmètre Lot 1 (réservés aux Lots 2 et 3)

* **Lot 2 (P1)** : clôture `FIXED` conditionnée par le périmètre `runs.scope_json` (P1-1), modèle orthogonal `presence`/`decision`/`issue_events` avec migration `PRAGMA user_version` (P1-2), identifiants stables `SA-XXXX` et empreintes SCA sans version (P1-3), `.sec-audit/decisions.json` versionné (P1-4), parallélisation / passe Trivy unique / `--profile pr` (P1-5), Phase 3 structurée `sec-audit-logic` (P1-6), `gitleaks dir` sur l'arbre de travail en plus de `gitleaks git` (P1-7).
* **Lot 3 (P2)** : profils de règles `community-high`, réécriture taint CWE-532, durcissement conteneur `--cap-drop=ALL --read-only`, `-c core.fsmonitor=false` sur `git`, `--json-schema` sur `claude`, CI GitHub Actions + `shellcheck` + `bats`.
* Note mineure observée : la règle `prompt-injection-comments.yaml` (catégorie `sast`, `generic`) pourrait aussi remonter si `sec-audit` s'auto-scanne sur `skills/01-triage-sast.md`, `tests/test_p0.py` ou `doc/review-opus55.md` (car ces fichiers citent littéralement les motifs d'injection) — comportement attendu et gérable via `.sec-auditignore` sur le dépôt `sec-audit` lui-même.
