# Architecture Decision Records (ADR) — `sec-audit`

## ADR-001 : Distribution via une image Docker *all-in-one* avec montage en lecture seule

* **Statut** : Accepté
* **Contexte** : L'adoption d'un outil d'audit local échoue généralement à cause de la friction d'installation (versions divergentes de `gitleaks`, `trivy`, `opengrep`, `python`, conflits d'OS). Le projet `sonar_sast` a montré l'efficacité d'une approche Docker éphémère, mais impose la copie de scripts dans le dépôt cible et un démarrage lent d'un serveur JVM.
* **Décision** : Emballer tous les scanners, les règles SAST et le moteur de normalisation/rapport dans une **unique image Docker multi-stage** (`sec-audit:local`), avec toutes les images sources épinglées par `<version>@sha256:<digest>`, pilotée par un wrapper CLI `bin/sec-audit` qui monte le dépôt cible en **lecture seule (`:ro`)** et écrit les livrables dans un dossier de sortie dédié (`.audit-report/`, protégé par un `.gitignore` contenant `*`).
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

## ADR-007 : Orchestration agnostique des CLI LLM en mode headless (`agy`, `claude -p`, `opencode`, `--llm-cmd`)

* **Statut** : Accepté (mis à jour en Lot 1 / P0-4 & P0-7)
* **Contexte** : Pour obtenir un rapport consolidé en une seule commande sans intervention manuelle entre les phases, `sec-audit` pilote différents agents LLM en ligne de commande (`agy`, `claude -p`, `opencode run`, ou `--llm-cmd`). Ces CLI s'exécutent avec le dépôt audité comme répertoire courant : un dépôt potentiellement hostile peut contenir des fichiers de configuration, hooks, serveurs MCP ou secrets locaux (`.env`, `*.pem`, `*.tfstate`).
* **Décision** :
  * Exécuter les phases 2 (`01-triage-sast.md`) et 3 (`02-business-logic.md`) via `src/sec_audit/llm_runner.py` avec drainage asynchrone de `stderr`, chien de garde temporel (`threading.Timer`) et terminaison du groupe de processus (`start_new_session=True` + `os.killpg` SIGTERM/SIGKILL) pour éviter tout interblocage ou processus orphelin (P0-7).
  * Appliquer un durcissement explicite et documenté honnêtement par provider (P0-4) :
    * **`claude`** : détecte les flags disponibles via `claude --help`. Active `--restricted --strict-mcp-config --allowedTools Read,Glob,Grep --output-format json` (ou repli avec avertissement sur `--setting-sources user --strict-mcp-config`), ajoute `--settings` refusant la lecture des fichiers de secrets (`Read(./.env*)`, `Read(**/.env*)`, `Read(**/*.pem)`, `Read(**/*.key)`, `Read(**/id_rsa*)`, `Read(**/*.tfstate*)`, `Read(**/.npmrc)`, `Read(**/.pypirc)`, `Read(**/.netrc)`) et `--add-dir <out_dir>` si le dossier de sortie est externe.
    * **`agy`** : `agy -p <prompt> --sandbox --output-format stream-json --disable-slash-commands --print-timeout <durée> --settings <readonly_permissions_json>` (+ `--add-dir <out_dir>` si externe). Vérifié sur la doc officielle Antigravity (`sandbox` & `permissions`) : `--sandbox` coupe le réseau sortant par défaut via namespaces Linux / Seatbelt et masque les chemins hôte sensibles (`~/.ssh`, `.env`), tandis que le répertoire projet reste monté ; le JSON `--settings` applique `Deny > Ask > Allow` avec une **liste blanche stricte de commandes** (`rg`, `grep`, `ls`, `cat`, `head`, `tail`, `wc`, `git ls-files`, `git log`, `git show`, `find` — sans `command(*)`), le refus de `write_file(*)`, `read_url(*)`, `execute_url(*)`, `download_url(*)`, `command(regex:.*-(delete|exec).*)` et des `read_file(...)` sur les fichiers de secrets.
    * **`opencode`** : **retiré de `detect_provider()`** (`--llm auto` ne le sélectionne plus). Sur `--llm opencode` explicite, affiche un avertissement clair indiquant l'absence de garantie lecture seule et injecte `OPENCODE_CONFIG_CONTENT` en best-effort (`edit`/`bash`/`shell`/`webfetch` à `deny`).
    * **`--llm-cmd`** : aucune restriction n'est appliquée par `sec-audit` (responsabilité utilisateur).
* **Conséquences** :
  * Les garanties de confinement de chaque adaptateur sont transparentes et vérifiées, sans sur-promesse « zéro risque ».
  * Le mode `--llm auto` ne sélectionne que des providers capables d'appliquer des restrictions explicites (`agy` ou `claude`).
* **Sources officielles** :
  * Antigravity CLI Headless Mode : https://antigravity.google/docs/cli/headless.md
  * Antigravity Sandbox : https://antigravity.google/docs/sandbox
  * Antigravity Permissions : https://antigravity.google/docs/permissions
  * Claude Code CLI (`--restricted`, `--strict-mcp-config`, `--settings`, `--add-dir`) : https://code.claude.com/ — https://docs.anthropic.com/
  * OpenCode Configuration & Permissions (`OPENCODE_CONFIG_CONTENT`) : https://opencode.ai/docs/permissions/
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
  * Garder le DAST strictement **optionnel** (ne pas alourdir `sec-audit:local` avec Java/ZAP ni tenter de démarrer arbitrairement les dépôts).
  * Invoquer l'image officielle épinglée par digest `ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` via `--dast-url` (`zap-baseline.py -J zap-baseline.json -r zap-baseline.html`) et `--dast-api` (`zap-api-scan.py -f openapi|graphql|soap -J zap-api.json -r zap-api.html`), avec purge préalable des anciens `zap-*.json` et enregistrement dans `scan-manifest.json`.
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

---

## ADR-012 : Fiabilité du gate CI, épinglage supply chain et anti-injection de prompt (Lot 1 / P0)

* **Statut** : Accepté
* **Contexte** : Pour qu'un outil d'audit serve de gate CI fiable sur des dépôts potentiellement non fiables, il ne peut tolérer ni la réapplication d'un triage périmé sur des IDs `F-NNN` renumérotés, ni l'échec silencieux d'un scanner, ni la suppression automatique d'une faille `HIGH`/`CRITICAL` par un LLM influencé par un commentaire du dépôt, ni des tags flottants (`:latest`, `@main`) exposés aux compromissions de chaîne d'approvisionnement (ex. incident Trivy mars 2026 `GHSA-69fq-xp46-6x23`).
* **Décision** :
  1. **Liaison `run_id` + empreintes stables (P0-1)** : chaque sortie LLM porte un en-tête `<!-- sec-audit: run_id=<N> compact_sha256=<hash> phase=<phase> -->` ; `apply_triage_to_db`, `render_report --final` et `--resume` refusent tout fichier périmé ; `sec-audit-triage` mappe par `fingerprint` (sans plage en JSON ; repli Markdown plafonné à 10 éléments) et les anciens rapports sont archivés dans `.audit-report/previous/` avant chaque Phase 1.
  2. **Mode fail-closed & gate pur (P0-2)** : purge `rm -f` avant chaque scanner, génération de `scan-manifest.json` (incluant `files_in_error` extraits des `toolExecutionNotifications` d'Opengrep), fonction pure `evaluate_gate(findings, spec)` (`src/sec_audit/gate.py` -> `gate.json`), et codes de sortie normalisés (`0` OK, `1` gate échoué, `2` usage, `3` scanner en échec/manquant sauf `--allow-scanner-failure`, `4` échec LLM avec `--require-llm`, `130` interruption).
  3. **FP LLM comme suggestion + preuves vérifiées + règle CWE-1427 (P0-3)** : un `FAUX_POSITIF` LLM laisse le `status` actif (`triage_status = LLM_FALSE_POSITIVE`), exige un champ `evidence` vérifié sur disque (sinon rétrogradé en `A_CONFIRMER`), reste visible et bloquant au gate pour `HIGH`/`CRITICAL` (`FP suggéré par LLM : à confirmer`) ; ajout de `rulesets/custom/prompt-injection-comments.yaml` (CWE-1427).
  4. **Rédaction défensive des snippets (P0-5)** : classification `secret` élargie aux motifs `password`/`token`/`credential`/`hardcoded` et CWE-798/259/321 + passe `redact_snippet()` sur tous les snippets (affectations littérales, motifs AWS/GitHub/Slack/PEM, chaînes haute entropie > 4.0).
  5. **Épinglage supply chain (P0-6)** : digests `@sha256:` sur `trivy:0.77.0`, `gitleaks:v8.30.1`, `python:3.12-slim` et `zaproxy:2.17.1`, `OPENGREP_VERSION=v2.2.0` vérifié par `sha256sum -c`, `OPENGREP_RULES_REF` figé sur un SHA de commit ; reportés dans `scan-manifest.json` et les rapports.
  6. **Détection des fichiers socles sécurité (P0-8)** : tokenisation des segments de chemin et camelCase (`is_core_security_path`) évitant les faux positifs `author.py`/`guardian.py` (note : `lib/sessionStorage.ts` reste intentionnellement classé `True` via le token `session`).
* **Sources officielles** :
  * Trivy Supply Chain Advisory (GHSA-69fq-xp46-6x23) : https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
  * CWE-1427 (LLM Prompt Injection) : https://cwe.mitre.org/data/definitions/1427.html
  * Opengrep CLI Exit Codes : https://opengrep.dev/
  * Gitleaks & Trivy CLI Exit Codes : https://github.com/gitleaks/gitleaks — https://trivy.dev/
