# Architecture Decision Records (ADR) — `sec-audit`

## ADR-001 : Distribution via une image Docker *all-in-one* avec montage en lecture seule

* **Statut** : Accepté
* **Contexte** : L'adoption d'un outil d'audit local échoue généralement à cause de la friction d'installation (versions divergentes de `gitleaks`, `trivy`, `opengrep`, `python`, conflits d'OS). Le projet `sonar_sast` a montré l'efficacité d'une approche Docker éphémère, mais impose la copie de scripts dans le dépôt cible et un démarrage lent d'un serveur JVM.
* **Décision** : Emballer tous les scanners, les règles SAST et le moteur de normalisation/rapport dans une **unique image Docker multi-stage** (`sec-audit:latest`), pilotée par un wrapper CLI `bin/sec-audit` qui monte le dépôt cible en **lecture seule (`:ro`)** et écrit les livrables dans un dossier de sortie dédié (`.audit-report/`).
* **Conséquences** :
  * Zéro installation sur le poste développeur (seul Docker est requis).
  * Aucune modification du dépôt audité.
  * Exécution reproductible sur poste développeur comme en CI/CD.
* **Sources officielles** :
  * Trivy GHCR : https://github.com/aquasecurity/trivy
  * Gitleaks GHCR : https://github.com/gitleaks/gitleaks
  * Opengrep releases : https://github.com/opengrep/opengrep/releases

---

## ADR-002 : Séparation stricte Déterministe / Agentique et compaction SARIF

* **Statut** : Accepté
* **Contexte** : Faire auditer un dépôt brut par un LLM coûte cher en tokens et génère des hallucinations. À l'inverse, les scanners statiques bruts produisent des faux positifs et ratent les failles de logique métier (IDOR/BOLA, workflows, race conditions).
* **Décision** :
  1. **Phase 1 (déterministe, 0 token)** : Gitleaks + Trivy + Opengrep produisent des rapports au format standard **SARIF 2.1.0** + un **SBOM CycloneDX**.
  2. **Couche de normalisation (`normalize.py`)** : fusionne les 3 SARIF, ignore les résultats supprimés inline (`suppressions` `inSource` d'Opengrep), extrait uniquement les champs utiles et des extraits de code bornés dans `findings-compact.json`.
  3. **Phase 2 & 3 (agentique)** : deux *skills* dédiés (`01-triage-sast.md`, `02-business-logic.md`) consomment `findings-compact.json` et le code source pour produire `TRIAGE.md` et `LOGIC_AUDIT.md`.
* **Conséquences** :
  * Réduction drastique des tokens consommés lors du triage.
  * Compatibilité native avec les plateformes ASPM/CI (OWASP DefectDojo, GitHub Code Scanning) via SARIF et OWASP Dependency-Track via CycloneDX.

---

## ADR-003 : Utilisation d'Opengrep + `opengrep-rules` (et exclusion de `--metrics`)

* **Statut** : Accepté
* **Contexte** : `semgrep/semgrep-rules` est passé sous *Semgrep Rules License v1.0* (restrictions de redistribution / usage dans des outils tiers). De plus, le moteur Opengrep a supprimé toute télémétrie ainsi que l'ancien flag `--metrics`.
* **Décision** :
  * Utiliser le moteur **Opengrep** (LGPL 2.1) avec les règles communautaires **`opengrep/opengrep-rules`** et un dossier local `rulesets/custom/`.
  * Filtrer lors du build Docker uniquement les sous-arborescences `security/` de `opengrep-rules` (tous langages) afin d'éliminer les fichiers non-règles (`.github/`, `template.yaml`, fixtures de tests) et de maximiser le rapport signal/bruit pour un audit de sécurité en < 1h.
  * Exporter en SARIF via `opengrep scan --sarif --sarif-output=...` sans le flag `--metrics`.
* **Sources officielles** :
  * Opengrep : https://github.com/opengrep/opengrep — https://opengrep.dev/
  * Opengrep Rules : https://github.com/opengrep/opengrep-rules
  * Semgrep Rules License : https://github.com/semgrep/semgrep-rules

---

## ADR-004 : Gitleaks v8.19+ (`git`/`dir`) avec `--redact` obligatoire

* **Statut** : Accepté
* **Contexte** : La commande `gitleaks detect` est dépréciée depuis Gitleaks v8.19+ au profit de `gitleaks git` (historique Git) et `gitleaks dir` (fichiers sans `.git`). Par ailleurs, laisser des secrets en clair dans les rapports JSON/SARIF expose ces secrets lors de la phase de triage LLM.
* **Décision** :
  * Détecter la présence de `.git` dans `/src` : exécuter `gitleaks git` si dépôt Git (avec `git config --global --add safe.directory '*'`), sinon `gitleaks dir`.
  * Toujours activer `--redact` et exporter en SARIF (`--report-format sarif`).
* **Sources officielles** :
  * Gitleaks CLI & Dockerfile : https://github.com/gitleaks/gitleaks

---

## ADR-005 : Trivy multi-scanners (`vuln,misconfig,license`) + SBOM CycloneDX + support air-gapped

* **Statut** : Accepté
* **Contexte** : Le besoin CRA identifié dans `AppSecStack` impose la génération d'un SBOM et le suivi des licences, en plus de la détection des CVE et misconfigurations IaC. De plus, Trivy contacte `ghcr.io` par défaut pour mettre à jour `trivy-db`, ce qui casse un mode réellement hors-ligne.
* **Décision** :
  * Exécuter Trivy en deux passes complémentaires sur `/src` :
    1. `trivy fs --scanners vuln,misconfig,license --severity HIGH,CRITICAL --format sarif`
    2. `trivy fs --scanners vuln --format cyclonedx --output /out/sbom.cdx.json`
  * Pré-télécharger `trivy-db` (`trivy image --download-db-only`) dans l'image Docker et exposer un mode `--offline` activant `--offline-scan --skip-db-update`.
* **Sources officielles** :
  * Trivy documentation (`fs`, CycloneDX, SARIF, Air-Gapped) : https://trivy.dev/

---

## ADR-006 : Exclusion de SonarQube Community du parcours rapide (et rapport HTML 100 % autonome)

* **Statut** : Accepté
* **Contexte** : *SonarQube Community Build* n'inclut pas le *Taint Analysis* (réservé aux éditions payantes Developer/Enterprise/Cloud) et impose plusieurs minutes de démarrage serveur.
* **Décision** : Ne pas inclure SonarQube dans l'exécution par défaut de `sec-audit`. Conserver `sonar_sast` comme outil complémentaire optionnel lorsque l'audit inclut la dette technique/maintenabilité ou une compilation `.NET`. Remplacer la dépendance au CDN Tailwind du rapport HTML par un rapport **HTML5 100 % autonome (CSS/JS inline)** généré par `render_report.py`.
* **Sources officielles** :
  * SonarQube Editions & Taint Analysis : https://docs.sonarsource.com/

---

## ADR-007 : Orchestration agnostique des CLI LLM en mode headless lecture seule (`agy`, `claude -p`, `opencode`, `--llm-cmd`)

* **Statut** : Accepté
* **Contexte** : Pour obtenir un rapport consolidé en une seule commande sans intervention manuelle entre les phases, `sec-audit` doit pouvoir piloter différents agents LLM en ligne de commande (`agy` pour Antigravity CLI, `claude -p` pour Claude Code, `opencode run`, ou toute CLI personnalisée).
* **Décision** :
  * Exécuter les phases 2 (`01-triage-sast.md`) et 3 (`02-business-logic.md`) via `src/sec_audit/llm_runner.py` en mode **headless lecture seule** : le LLM inspecte le dépôt et `findings-compact.json`, renvoie uniquement le Markdown sur `stdout`, et `sec-audit` écrit lui-même `TRIAGE.md` et `LOGIC_AUDIT.md`, puis déclenche automatiquement `--finalize`.
  * Adaptateurs natifs vérifiés :
    * **`agy`** : `agy -p <prompt> --sandbox --output-format json --disable-slash-commands --print-timeout <durée> --settings <readonly_permissions_json>` (+ `--add-dir <out_dir>` si le dossier de sortie est hors du dépôt, `--model`, `--effort`). Grâce à la précédence `Deny > Ask > Allow`, le JSON `--settings` éphémère combine `allow: ["read_file(...)", "command(*)"]` (évitant les faux refus sur les redirections `2>/dev/null`, pipelines `awk`/`sed` ou brace expansions) avec une liste `deny` stricte (`write_file(*)`, `read_url(*)`, `execute_url(*)`, `download_url(*)`, `command(rm/mv/cp/git push/curl/wget/sudo/...)`) et le confinement OS `--sandbox` — sans jamais recourir à `--dangerously-skip-permissions`.
    * **`claude`** : `claude -p <prompt> --allowedTools "Read,Glob,Grep" --output-format text` (+ `--model`), strictement borné aux outils de lecture.
    * **`opencode`** : `opencode run <prompt>` (+ `-m <model>`).
    * **`--llm-cmd`** : commande générique recevant le prompt sur `stdin` ou via le placeholder `{prompt_file}`.
* **Conséquences** :
  * Zéro risque de modification accidentelle du code source audité par le LLM.
  * Un développeur ou DevSecOps obtient le rapport final consolidé (`AUDIT_REPORT.html` + `AUDIT_REPORT.md`) en une seule commande (`sec-audit --llm agy .` ou `sec-audit --llm claude .`).
* **Sources officielles** :
  * Antigravity CLI Headless Mode : https://antigravity.google/docs/cli/headless.md
  * Antigravity CLI Reference : https://antigravity.google/docs/cli/reference.md
  * Antigravity Permissions : https://antigravity.google/docs/permissions.md
  * Claude Code Headless / Print Mode (`claude -p`, `--allowedTools`) : https://code.claude.com/ — https://docs.anthropic.com/
  * Google AI / Gemini Safety Filters & Defensive Coding Best Practices : https://ai.google.dev/ — https://aistudio.google.com/docs/troubleshooting

---

## ADR-008 : Posture de prompting strictement défensive (prévention des faux positifs de filtres de sécurité)

* **Statut** : Accepté
* **Contexte** : Lors d'audits sur du code réel, demander à un LLM de générer un « scénario d'exploitation concret (requête précise) » ou citer des cibles réseau sensibles (ex. IP de métadonnées cloud) peut déclencher les filtres de sécurité des modèles (*content safety filters* sur la sortie) malgré un contexte légitime d'audit interne.
* **Décision** :
  * Cadrer explicitement tous les *skills* et le préambule `llm_runner.py` en **revue de code défensive, durcissement applicatif et remédiation**.
  * Demander exclusivement des **constats d'écarts de contrôle (`fichier:ligne` + CWE/OWASP)** et des **correctifs défensifs minimaux**, avec interdiction explicite de produire des payloads offensifs ou requêtes d'exploitation.
  * Rendre l'orchestrateur résilient : en cas d'échec d'une des deux phases LLM, afficher un diagnostic clair sans traceback brut et exécuter malgré tout la consolidation finale (`AUDIT_REPORT.html`) avec les phases réussies.

---

## ADR-009 : Exclusions homogènes, suivi tokens/coût (`llm-metrics.json`) et reprise `--resume`

* **Statut** : Accepté
* **Contexte** : Sur des dépôts volumineux, analyser des dossiers générés/dépendances ou laisser la Phase 3 explorer librement sans budget consomme trop de temps et de tokens (ex. > 120 étapes). En cas d'interruption (`Ctrl+C` ou timeout), recommencer de zéro gaspille le travail déjà payé.
* **Décision** :
  * Honorer `.gitignore` par défaut sur toute la chaîne : transmission de `GIT_DIR`/`GIT_WORK_TREE` à Opengrep (pour respecter nativement `.gitignore` y compris dans les sous-modules Git), chargement des motifs positifs de `.gitignore` dans Trivy (`--skip-dirs`/`--skip-files`) et Gitleaks `dir`, et utilisation de `git ls-files --cached --others --exclude-standard` dans `issue_db.py` (opt-out disponible via `--no-gitignore`).
  * Exclure par défaut les dossiers non pertinents (`.audit-report`, `node_modules`, `vendor`, `dist`, `dev-dist`, `build`, `target`, `coverage`, `.venv`, `.next`, `bin`, `obj`, `*.min.js`, `*.map`) sur Opengrep (`--exclude`), Trivy (`--skip-dirs`/`--skip-files`) et Gitleaks `dir` (TOML éphémère `[extend] useDefault = true` + `[allowlist]`), avec surcharge via `.sec-auditignore`.
  * Borner la Phase 3 (`skills/02-business-logic.md`) à 1–2 commandes de cartographie pré-filtrée et 15–20 fichiers critiques maximum.
  * Persister les métriques par phase et cumulées dans `.audit-report/llm-metrics.json` (`agy` `stream-json` + `claude -p --output-format json` incluant `total_cost_usd` et `session_id`) et les afficher dans `AUDIT_REPORT.html`/`.md`.
  * Implémenter `--resume` : checkpoint par phase + reprise intra-phase via `agy --conversation <id>` / `claude --resume <session_id>` après `SIGINT` ou timeout.
* **Sources officielles** :
  * Trivy (`--skip-dirs`, `--skip-files`) : https://trivy.dev/
  * Gitleaks (`[allowlist]`) : https://github.com/gitleaks/gitleaks
  * Antigravity CLI (`--conversation`, `stream-json`, `usage`) : https://antigravity.google/docs/cli/headless.md
  * Claude Code (`--output-format json`, `session_id`, `--resume`, `total_cost_usd`) : https://code.claude.com/

---

## ADR-010 : DAST dynamique optionnel via OWASP ZAP conteneurisé (`--dast-url`, `--dast-api`)

* **Statut** : Accepté
* **Contexte** : L'analyse statique et la revue LLM couvrent le code source sans déploiement, mais ne testent pas le comportement HTTP réel en exécution (en-têtes CSP/HSTS/CORS, cookies `HttpOnly`/`Secure`/`SameSite`, endpoints debug exposés, stacktraces, injections API actives).
* **Décision** :
  * Garder le DAST strictement **optionnel** (ne pas alourdir `sec-audit:latest` avec Java/ZAP ni tenter de démarrer arbitrairement les dépôts).
  * Invoquer l'image officielle `ghcr.io/zaproxy/zaproxy:stable` via `--dast-url` (`zap-baseline.py -J zap-baseline.json -r zap-baseline.html`) et `--dast-api` (`zap-api-scan.py -f openapi|graphql|soap -J zap-api.json -r zap-api.html`), avec `--network host` automatique pour les cibles `localhost`/`127.0.0.1`.
  * Parser le JSON traditionnel ZAP dans `normalize.py` (catégorie `dast`) afin d'unifier les résultats dans `findings-compact.json`, le triage LLM Phase 2 et `AUDIT_REPORT.html`.
* **Sources officielles** :
  * OWASP ZAP Docker (`zap-baseline.py`, `zap-api-scan.py`, `-J` JSON report) : https://www.zaproxy.org/docs/docker/

---

## ADR-011 : Opengrep intra/inter-fichiers et base vivante SQLite + JSON avec invalidation multi-fichiers

* **Statut** : Accepté
* **Contexte** : L'analyse statique doit tracer les flux inter-fonctions et inter-fichiers dès la Phase 1, et les équipes ont besoin d'un suivi vivant des issues entre sessions (identifier `NEW`, `REOPENED`, auto-clôturer `FIXED`, mémoriser `FALSE_POSITIVE`/`ACCEPTED_RISK`) sans déployer de serveur ASPM, tout en restant compatible avec les artifacts CI et les analyses multi-fichiers.
* **Décision** :
  * Activer `--taint-intrafile --enable-interfile --interfile-timeout=180` sur Opengrep `v2.1+` en Phase 1 (toujours sur l'ensemble du dépôt).
  * Implémenter `src/sec_audit/issue_db.py` en `sqlite3` natif (`sec-audit.db`, surchargeable via `--db PATH` pour les artifacts CI) avec export JSON déterministe (`issues-state.json`), laissant au mainteneur le choix d'historiser ou non via `.gitignore`.
  * Utiliser des empreintes SHA-256 résilientes aux décalages de lignes et invalider les décisions (`NEEDS_RECHECK`) dès qu'un fichier quelconque de la chaîne de preuve (`related_files`) change de hash SHA-256 ou atteint sa date d'expiration.
  * Utiliser les fichiers modifiés comme points d'entrée multi-fichiers en Phase 3 (et basculer en revue complète si un fichier socle auth/security/route change ou si `--full` est passé).
* **Sources officielles** :
  * Opengrep v2.0+ (`--taint-intrafile`, `--enable-interfile`, `--interfile-timeout`) : https://github.com/opengrep/opengrep — https://opengrep.dev/
