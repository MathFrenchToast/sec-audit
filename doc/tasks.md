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
- [x] **13. Jalon J0 : Prérequis sécurité Lot 1 (`L1-1` & `L1-5`)**
  - Enregistrement du brief d'orientation détection dans `doc/brief-detection.md`.
  - `L1-1` : durcissement de la liste blanche `agy` (retrait de `cat`/`head`/`tail`/`find`, correction regex sans `\b` devant `-` pour bloquer `-delete`/`-exec`/`-fprint`, `rg --pre`, `git --output`/`-c`, redirections/subshells et fichiers sensibles en argument shell).
  - `L1-5` : élargissement de `redact_snippet()` (`DB_PASSWORD`, `dbPassword`, clés JSON, `Bearer`/`Basic`, valeurs `.env` sans quotes) avec tests TDD dans `tests/test_j0.py`.
- [x] **14. Jalon J1 : Banc de mesure de la détection (`D0` — `bench/`)**
  - Création de `bench/` (`targets.json`, `ground_truth/{juice-shop,crapi,nodegoat}.json`, `score.py`, `run_bench.py`, `README.md` avec proposition de 12 avis GHSA) + tests unitaires `tests/test_bench.py`.
  - Ligne de base Phase 1 mesurée sur `a7fe24e` dans `bench/RESULTS.md`.
- [x] **15. Jalon J2 : Architecture de détection & suivi différentiel (`D1` — ADR-013 Accepté)**
  - Rédaction et validation de l'**ADR-013** (`Accepté`) dans `doc/adr.md` : auto-détection de stack par contenu du dépôt, contrats JSON versionnés (`surface.json`, `candidates.json`, verdicts/traces, `coverage.json`), parallélisme + cache SQLite différentiel, règles Opengrep + Python stdlib pur, résumé exécutif ≤ 10 lignes en Phase 3.
- [x] **16. Jalon J3 : Cartographie déterministe (`D2` — `surface.json` & auto-détection stack)**
  - Création des rulesets `rulesets/inventory/{express-nestjs,python-web,java-spring,sinks}.yaml` (37 règles validées par Opengrep `2.2.0`).
  - Création de `src/sec_audit/surface.py` : auto-détection des langages (façon GitHub Linguist) + frameworks par manifestes, sélection dynamique des rulesets d'inventaire, génération de `surface.json` avec IDs stables sans numéro de ligne (`ep-…`, `sk-…`), `auth` (`present`/`absent`/`unknown`) et `id_params`.
  - Intégration dans `Dockerfile`, `bin/container-entrypoint.sh` (`[3b/4]` + `scan-manifest.json`) et `src/sec_audit/issue_db.py` (`core_security_changed` basé sur `surface.json`).
  - Fixtures (`tests/fixtures/inventory/{express,python-web,java-spring}`), tests TDD (`tests/test_d2_surface.py`), comptage Juice Shop (`111/111 = 100 %`, `4 s`) et run du banc `bench/RESULTS.md`.
- [x] **17. Jalon J4 : Séparation `detect`/`candidate` (`D3`) & Vérification LLM parallèle (`D4`)**
  - `D3` : création de `src/sec_audit/candidates.py`, génération de `/opt/sec-audit/rules/rules-index.json` dans `Dockerfile`, séparation `detect` (findings-compact.json) vs `candidate` + `sink-inventory` (`candidates.json`, `coverage.json`, plafond priorisé `--max-candidates 400`).
  - `D4` : création de `src/sec_audit/verify.py` et `skills/03-verify-candidates.md` : validation déterministe des traces sur disque (anti-symlink/traversal, `entrée non inventoriée`), table pure `compute_contextual_severity()`, exécution parallèle par lots (`--llm-jobs 4`, 1 relance), migration SQLite `PRAGMA user_version = 2` (`verify_cache` différentiel).
  - Tests TDD (`tests/test_j4_d3_d4.py` : 53/53 tests OK, 0 warning) et run du banc `bench/RESULTS.md`.
- [x] **18. Jalon J5 : Revue de logique métier guidée par l'inventaire (`D5`)**
  - Réécriture de `skills/02-business-logic.md` (checklist fermée 7 points par endpoint + passe transverse `global-config` + JSON structuré `sec-audit-logic` + garde-fous anti-injection).
  - Création de `src/sec_audit/logic_audit.py` : priorisation 4 niveaux (`auth: absent` → `id_params` → écritures → reste), lots ≤ 10 endpoints regroupés par ressource, exécution parallèle (`--llm-jobs`, 1 relance, `--logic-time-budget`), passe `global-config`, cache différentiel SQLite (`verify_cache`), validation déterministe des traces et sévérité en contexte, export `logic-audit.json`, mise à jour `coverage.json`, fusion `category="logic"` dans `findings-compact.json` et synthèse courte `LOGIC_AUDIT.md` (≤ 10 lignes).
  - Adaptation de `verify.py` (`require_candidate_sink_match`), `issue_db.py` (empreintes stables `llm-logic`/`llm-verify`, suivi multi-fichiers des traces, non auto-clôture des issues `logic`) et câblage dans `bin/sec-audit` (repli automatique si `surface.json` n'a pas d'endpoints).
  - Tests TDD (`tests/test_j5_d5.py`) et mesure banc D0 (`bench/RESULTS.md`).
- [x] **19. Jalon J6 : Nouveau rapport orienté détection (`D7`)**
  - Refonte de `src/sec_audit/render_report.py` (`AUDIT_REPORT.html` & `AUDIT_REPORT.md` 100 % autonomes, zéro CDN) : en-tête (confirmées par sévérité en contexte, durée/coût, couverture en une ligne), failles confirmées avec chemins de preuve cliquables et extraits de 3 lignes confinés/masqués (`redact_snippet`), section `À confirmer` (`UNCERTAIN`), regroupement déterministe des dépendances (« mettre à jour X vers Y ») + hygiène, **Carte de couverture obligatoire** (endpoints, langages sans règles, fichiers non parsés, exclusions, candidats coupés, lots LLM en échec), annexes `detect` filtrables et traçabilité scanners.
  - Passage de `--src-dir` depuis `bin/sec-audit` et tests TDD (`tests/test_j6_d7.py` : jeu complet + échappement XSS strict).
- [x] **20. Jalon J7 : Nouvelles détections haute valeur (`D6.1`–`D6.4`)**
  - `D6.1` : `rulesets/custom/cicd-security.yaml` — pipelines CI/CD GitHub Actions (`github.event.*` dans `run:`, `pull_request_target` + checkout PR, actions non épinglées par SHA) et Azure Pipelines (variables PR dans `script:`/`bash:`/`pwsh:`, tâches non épinglées).
  - `D6.2` : `rulesets/custom/supply-chain.yaml` — hooks npm `preinstall`/`install`/`postinstall`, `curl/wget | sh/bash`, images Dockerfile non épinglées `@sha256:`, registres/index alternatifs (`.npmrc`, `pip.conf`, `--extra-index-url`).
  - `D6.3` : `src/sec_audit/reachability.py` — atteignabilité SCA déterministe avant LLM (JS/TS, Python + alias PyPI, Java/Kotlin, Go, C# hors tests), rétrogradation `not_imported` en `INFO` (regroupé dans Hygiène en D7) et câblage dans `normalize.py`.
  - `D6.4` : `rulesets/custom/framework-misconfig.yaml` — mode debug, CORS `*` + credentials, CSRF désactivé, cookies sans `Secure`/`HttpOnly`, secrets session/JWT codés en dur, vérification JWT désactivée et algorithme `none` (Express/NestJS, FastAPI/Django/Flask, Spring).
  - Fixtures positives et négatives (`tests/fixtures/d6/{positive,negative}/`), validation `opengrep scan --validate`, tests TDD (`tests/test_j7_d6.py` : 68/68 OK) et mesure banc D0 (`bench/RESULTS.md`).
- [x] **Vague 1 — Corrections superviseur Priorité 1 (`R1`, `R10`, `R3`, `R2`)**
  - **R1** : promotion des règles `mode: taint` + `severity: ERROR` en `detect` (`candidates.py`), section obligatoire « Candidats non vérifiés » (MD + HTML) avec cause explicite et liste dans `coverage.json`, option CLI `--resume-verify`.
  - **R10** : l'atteignabilité SCA (`reachability.py`) ne masque ni ne rétrograde plus jamais une CVE sous `LOW` (`not_imported` = simple indication), détection étendue aux références chaînes/config (`ejs`, `pg`/Sequelize, etc. → `unknown`).
  - **R3** : journalisation des causes d'échec dans `coverage.json["llm"]["batch_failures"]`, récupération des tableaux JSON tronqués (`_salvage_json_objects`) et bissection automatique des lots en échec (`k → k//2 → 1`) dans `verify.py`.
  - **R2** : scoring `--strict` (±3 lignes, classe exacte, sink uniquement, `CONFIRMED` uniquement) + `recall@CONFIRMED` séparé de `UNCERTAIN` (`score_both`), adjudication TP/FP (`bench/adjudication/`), `--repeat N` (stabilité Jaccard), suppression du doublon dans `bench/RESULTS.md`, cible non contaminée `bench/synthetic_app/` (5 failles dont 1 faille CI/CD réelle + 2 endpoints sûrs).
  - Tests TDD dédiés (`tests/test_p1_fixes.py`).
- [x] **Vague 2 — Corrections superviseur Priorité 2 (`R5`, `R6`, `R4`, `R11`) + Stack `R7` (C# / .NET)**
  - **R5** : `REFUTED` exige une étape `role: "mitigation"` validée et hachée sur disque (sinon rétrogradé `UNCERTAIN`), clé de cache SQLite composite (`item_id::provider::model::skill_sha256`), interdiction de `REFUTED` dans tout fichier signalé `CWE-1427` (`prompt-injection-comments`).
  - **R6** : exécution de toutes les phases LLM sur une copie temporaire assainie (`src/sec_audit/sanitize_workspace.py`, sans `.git/`, sans fichiers sensibles, valeurs Gitleaks masquées en préservant les numéros de ligne 1:1) avec validation des traces sur le dépôt réel ; retrait de `git log`/`git show` et refus de `rg -u`/`--unrestricted`/`--no-ignore`.
  - **R4** : option globale `--time-budget DUR` dans `bin/sec-audit` partagée entre D4 et D5, alignement de la durée cible (`15–45 min`) dans `doc/brief-detection.md` et `doc/adr.md`.
  - **R7 (C# / .NET, strictement additif)** : `rulesets/inventory/dotnet-aspnet.yaml` (Minimal APIs + MVC + `[Authorize]`/`[AllowAnonymous]`), sinks C# dans `rulesets/inventory/sinks.yaml`, 4 règles ASP.NET Core dans `rulesets/custom/framework-misconfig.yaml`, support `surface.py` + fixtures `tests/fixtures/inventory/dotnet-aspnet/` + bandeau d'alerte en tête de rapport pour toute stack applicative non couverte.
  - **R11** : `spring-csrf-disabled` exclut `SessionCreationPolicy.STATELESS`, regroupement par fichier des règles d'épinglage en Hygiène (`group_pinning_hygiene`), top-10 règles dans `bench/run_bench.py`, faille CI/CD réelle dans la vérité terrain (`syn-05`).
  - Tests TDD dédiés (`tests/test_p2_and_dotnet.py` : 81/81 OK avec `-W error::ResourceWarning`).
- [x] **Vague 2 bis — Correctifs issus du retour de validation (`eb1a624`) & mesures live**
  - **R6 (Point 1)** : suppression totale des liens physiques (`os.link`) dans `sanitize_workspace.py` → copies indépendantes en lecture seule (`0o444`), et masquage ligne à ligne `redact_snippet()` appliqué à **tous les fichiers texte** (≤ 2 Mo), même non signalés par Gitleaks.
  - **R5 (Point 5)** : durcissement déterministe de `role: "mitigation"` dans `verify.py` (refus des fichiers de documentation/markdown/texte/lockfiles/tests, lignes vides, purs commentaires et prose sans jeton de code).
  - **R7 (Point 4)** : extension d'ASP.NET Core (`dotnet-aspnet.yaml` + `surface.py` + `tests/fixtures/inventory/dotnet-aspnet/AdminController.cs` et `Program.cs`) validée via Opengrep 2.2.0 dans Docker : `[Route("api/[controller]")]` + routes relatives, `[Authorize]` hérité de la classe (avec surcharge `[AllowAnonymous]`), actions `public async Task<...>`, et `MapGroup("/api/v1").RequireAuthorization()`.
  - **R2 (Point 3)** : colonne **« Rappel si tout vérifié »** (plafond avec candidats non vérifiés) et section **« Santé LLM & Vérification »** ajoutées à `bench/score.py` et `bench/run_bench.py` ; étiquetage honnête `pré-adj. agent` sur `bench/adjudication/nodegoat.json` et `smoke-test-agent-authored` sur `synthetic-app`.
  - **Mineurs (R11)** : déduplication sur `(file, line)` entre `sec-audit.cicd.gha-unpinned-action` et `third-party-action-not-pinned-to-commit-sha` (-43 doublons sur `crapi`) ; resserrement de `prompt-injection-comments.yaml` (14 → 0 FP sur `juice-shop`).
  - **Section benchmark ajoutée au `README.md`** avec liens vers les dépôts cibles épinglés, les vérités terrain et les mesures actuelles.
- [ ] **Vague 3 (Priorité 3, à valider)** : `R8` (empreinte `logic` par `(endpoint_id, item_checklist)` + clôture) et refactorings mineurs (factorisation sous-processus `verify.py`/`llm_runner.py`, découpage `render_report.py` et `logic_audit.py`).

---

## Notes, constats live & propositions pour le reviewer

### 1. Mesures réelles post-correctifs (Point 2)

| Cible | Mode | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Jaccard (2 runs) | Lots LLM en échec | Candidats vérifiés | Durée / tokens |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`synthetic-app`** *(smoke-test)* | `--full --llm agy --repeat 2` | **5/5** (100.0 %) | 5/5 (100.0 %) | **0.8571** | **0/6 (0.0 %)** | 6/6 (`C=3, U=1, R=2`) | 391.6 s / 37 743 tok |
| **`nodegoat`** *(OWASP)* | `--full --llm agy --repeat 2` | **4/6** (66.7 %) | **6/6** (100.0 %) | **0.8944** | **1/27 (3.7 %)** | 53/54 (`C=13, U=33, R=7`) | 825.5 s / 109 713 tok |

- **Progrès R3 démontré** sur NodeGoat : les lots LLM en échec passent de **3/11 (27.3 %, 24/57 non vérifiés)** à **1/27 (3.7 % < cible 5 %, 53/54 vérifiés)**, avec le seul candidat non vérifié (`cd-2eb27b5451766c98`) tracé explicitement avec sa cause dans `coverage.json` et le rapport.
- **Stabilité R2 démontrée** : Jaccard **0.8571** (`synthetic-app`) et **0.8944** (`nodegoat`), largement au-dessus du seuil ≥ 0.70.
- **Durée R4** : 13 min 45 s sur NodeGoat (dans la fenêtre cible ADR-013 `15–45 min`).

### 2. Diagnostic factuel sur l'effet de R5 (`UNCERTAIN=33` sur NodeGoat)

L'inspection de `verified-candidates.json` sur NodeGoat confirme la pertinence de la question soulevée par la revue :
- Sur les **candidats de code applicatif** (routes, DAO, middlewares), la garde R5 n'a créé **aucun bruit** : `CONFIRMED=13`, `REFUTED=7`, **`UNCERTAIN=0`**.
- **31 des 33 `UNCERTAIN`** proviennent d'une seule règle communautaire Opengrep (`rules.community.json.npm.security.package-dependencies-check` sur `package.json`), qui fait **doublon avec Trivy SCA** et que le LLM réfutait en citant `package-lock.json` (rejeté par la règle R5 interdisant les lockfiles comme `mitigation`). Les 2 derniers `UNCERTAIN` concernent `express-cookie-session-*` sur `server.js`.
- **Écarts strict vs souple sur NodeGoat** (`4/6` strict vs `6/6` souple) : les 2 challenges (`idor` sur `allocations.js` et `xss` sur `profile.js`) sont bien trouvés et confirmés en souple, mais décalés en classe/ligne par rapport à la tolérance stricte (±3 lignes / sink exact).

### 3. Propositions soumises au reviewer / mainteneur

1. **Filtrer la règle doublon `package-dependencies-check` (recommandé, gain immédiat)** :
   - Exclure `rules.community.json.npm.security.package-dependencies-check` (et règles JSON équivalentes purement SCA déjà couvertes par Trivy) de la génération de candidats Opengrep.
   - Impact attendu sur NodeGoat : **-57 % de candidats inutiles** (54 → ~23), suppression des 31 `UNCERTAIN` parasites, et baisse proportionnelle de la durée/tokens de D4 (~-4 à 5 min).
2. **Compléter la couverture du banc complet LLM** :
   - Lancer `--full --llm agy` sur **`juice-shop`** et **`crapi`** avec `--time-budget 30m` pour mesurer en conditions réelles le rappel strict/souple, la durée réelle (R4) et le comportement du budget temps sur de gros dépôts.
   - **Cible externe non contaminée (R2)** : remplacer/compléter le smoke-test `synthetic-app` par un dépôt externe choisi par le mainteneur ou un jeu de 2–3 avis **GHSA récents (2025–2026)** avec commit vulnérable épinglé.
   - **Validation humaine de `bench/adjudication/nodegoat.json`** : faire valider (ou amender) par le mainteneur les 20 jugements pré-adjudiqués pour passer de `pré-adj. agent` à `adj. humaine`.
3. **Priorité 3 (`R8` + refactorings mineurs)** :
   - `R8` : baser l'empreinte des constats `logic` D5 sur `(endpoint_id, checklist_item)` et permettre leur clôture propre lorsque l'endpoint est revu sans constat sur cet item.
   - Refactoring : factoriser l'exécution des sous-processus LLM entre `verify.py`, `logic_audit.py` et `llm_runner.py`, et découper `render_report.py` et `logic_audit.py`.
