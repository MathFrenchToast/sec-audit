# `sec-audit` — Audit de sécurité applicative clé en main (< 1h)

`sec-audit` est un toolkit d'audit de sécurité **all-in-one** conçu pour qu'un développeur ou un ingénieur DevSecOps puisse auditer n'importe quel dépôt local en **une commande**, sans rien installer sur son poste (hormis Docker), et obtenir un rapport complet en **moins d'une heure**.

Il combine :
1. **Une phase déterministe conteneurisée (0 token, ~2 à 5 min)** :
   * **Gitleaks** (`git` / `dir` avec `--redact`) → secrets dans l'historique ou les fichiers, sans jamais exposer la valeur brute.
   * **Trivy** (`vuln,misconfig,license` + **SBOM CycloneDX**) → CVE dépendances, IaC (Dockerfile, Terraform, Kubernetes), licences et SBOM prêt pour la conformité CRA.
   * **Opengrep** (`opengrep-rules` filtré sécurité + `rulesets/custom/`) → SAST multi-langages hors ligne.
   * **Normaliseur SARIF + Générateur HTML autonome** → `findings-compact.json` (optimisé LLM), rapports `.sarif`, `sbom.cdx.json`, `SUMMARY.md` et `audit-report.html` (zéro CDN).
2. **Une phase agentique (LLM via skills, ~35 à 45 min)** :
   * [skills/01-triage-sast.md](skills/01-triage-sast.md) → triage Vrai/Faux positif et reachability CVE → `TRIAGE.md`.
   * [skills/02-business-logic.md](skills/02-business-logic.md) → audit hors-SAST (IDOR/BOLA, authz, workflows, race conditions, SSRF) → `LOGIC_AUDIT.md`.
3. **Une consolidation finale (~5 min)** :
   * `sec-audit --finalize /chemin/vers/repo` intègre `TRIAGE.md` et `LOGIC_AUDIT.md` dans le rapport final `AUDIT_REPORT.html` + `AUDIT_REPORT.md`.

---

## Prérequis

* **Docker** (recommandé — mode zéro installation sur le poste)
* *(Optionnel)* Un agent CLI LLM (`claude-code`, `gemini-cli`, `opencode`, `agy`, etc.) pour les phases 2 et 3.

---

## Démarrage rapide

### 1. Construire l'image Docker (une seule fois)
```bash
./bin/sec-audit --build
```
*(L'image embarque Gitleaks, Trivy + `trivy-db`, Opengrep + les règles sécurité `opengrep-rules`, et le pipeline Python.)*

### 2. Lancer l'audit complet en 1 commande (Déterministe + LLM CLI + Rapport final)

`sec-audit` pilote directement votre agent LLM en mode headless **lecture seule** (`agy`, `claude -p`, `opencode`, ou commande personnalisée), capture `TRIAGE.md` et `LOGIC_AUDIT.md`, puis génère automatiquement `AUDIT_REPORT.html` et `AUDIT_REPORT.md` :

```bash
# Avec Antigravity CLI (agy -p)
./bin/sec-audit --llm agy /chemin/vers/mon-repo

# Avec Claude Code (claude -p --allowedTools "Read,Glob,Grep")
./bin/sec-audit --llm claude /chemin/vers/mon-repo

# Avec OpenCode (opencode run)
./bin/sec-audit --llm opencode /chemin/vers/mon-repo

# Auto-détection du CLI disponible sur le poste (agy -> claude -> opencode)
./bin/sec-audit --llm auto /chemin/vers/mon-repo

# Avec une CLI personnalisée (lit le prompt sur stdin ou via {prompt_file})
./bin/sec-audit --llm-cmd "gemini -p" /chemin/vers/mon-repo
```

Options LLM utiles :
* `--llm-model MODEL` : force le modèle (`--model` pour `agy`/`claude`, `-m` pour `opencode`). Exemples `agy` : `gemini-4-carbon-medium`, `gemini-4-neon-high`, `claude-sonnet-5-5-medium`.
* `--llm-effort LEVEL` : niveau de raisonnement pour `agy` (`low`, `medium`, `high`, `xhigh`, `max`).
* `--llm-timeout 15m` : timeout par phase LLM (défaut : `15m`).
* `--resume` : **reprise automatique** (saute les phases déjà produites dans `.audit-report/` et reprend une conversation `agy`/`claude` interrompue par `Ctrl+C` ou timeout via son `conversation_id`/`session_id`).
* `--llm-only` : ignore la Phase 1 Docker si `findings-compact.json` existe déjà, et relance uniquement les phases LLM + consolidation finale.
* `--skip-triage` / `--skip-logic` : n'exécuter qu'une des deux phases LLM.
* `--dry-run-llm` : afficher les commandes CLI exactes sans appeler le LLM.

### Exclusions de fichiers non pertinents
* **`.gitignore` respecté par défaut** : Opengrep (y compris sur les sous-modules Git), Trivy, Gitleaks `dir` et le suivi de hashs `issue_db` honorent automatiquement le `.gitignore` du dépôt (désactivable ponctuellement via `--no-gitignore`).
* **Exclusions génériques par défaut** : `node_modules`, `vendor`, `dist`, `dev-dist`, `build`, `target`, `coverage`, `.venv`, `.next`, `bin`, `obj`, `.audit-report`, `*.min.js`, `*.bundle.js` et `*.map` (les lockfiles restent scannés par Trivy pour le SCA/SBOM).
* **Complément par projet** : ajoutez un fichier `.sec-auditignore` à la racine du dépôt (un motif ou glob par ligne, commentaires `#` acceptés) pour exclure des dossiers commités mais bruités.

### Base vivante des issues (SQLite + JSON, delta & suivi multi-fichiers)
À chaque scan, `sec-audit` synchronise automatiquement les findings dans une base SQLite légère (`.audit-report/sec-audit.db`, surchargeable via `--db PATH` pour réutilisation en artifact CI) et exporte un instantané lisible `.audit-report/issues-state.json` :
* **Empreintes stables** (`fingerprint` SHA-256 résilient aux décalages de lignes).
* **Cycle de vie automatique** : `NEW`, `OPEN`, `REOPENED`, `FIXED` (auto-clôturée si le scanner a tourné), `FALSE_POSITIVE`, `ACCEPTED_RISK`, `NEEDS_RECHECK`.
* **Boucle Phase 2 → BDD → HTML** : lors de la consolidation (`--finalize` ou fin des phases LLM), les verdicts de `TRIAGE.md` sont appliqués automatiquement (sans écraser les décisions humaines). Les **faux positifs purs** sont masqués par défaut derrière une case à cocher dans `AUDIT_REPORT.html`, tandis que les alertes **`NON ATTEIGNABLE` avec purge recommandée** (ex. dépendance inutilisée ou branche morte de lockfile) restent **toujours visibles** avec un badge `HYGIÈNE / PURGE` et un encart dédié.
* **Invalidation multi-fichiers** : si un fichier lié (`--related-file`) change de hash SHA-256 ou si une date `--expires` expire, une issue mémorisée repasse automatiquement en `NEEDS_RECHECK`.
* **Analyse incrémentale** : les phases LLM se concentrent sur le delta (`NEW`/`REOPENED`/`NEEDS_RECHECK` et fichiers modifiés comme points d'entrée multi-fichiers ; bascule automatique en revue complète si un fichier socle auth/security/route change ou via `--full`).

```bash
# Lister les issues actives
./bin/sec-audit issues list /chemin/vers/mon-repo --status NEW,OPEN,REOPENED,NEEDS_RECHECK

# Marquer un faux positif en liant le middleware amont (invalidation auto si ce fichier change)
./bin/sec-audit issues set F-001 --status FALSE_POSITIVE --reason "Validé par middleware auth" --related-file src/auth.py /chemin/vers/mon-repo

# Utiliser une base externe (ex. artifact CI)
./bin/sec-audit --db ./ci-cache/sec-audit.db --llm agy /chemin/vers/mon-repo
```

### DAST dynamique optionnel (OWASP ZAP)
Si l'application auditée tourne déjà (en local ou en staging), ajoutez `--dast-url` et/ou `--dast-api` :
```bash
# Scan passif rapide (~1-2 min, sûr sur local/staging) + SAST/SCA + LLM :
./bin/sec-audit --dast-url http://localhost:8000 --llm agy /chemin/vers/mon-repo

# Scan API sur un schéma OpenAPI/GraphQL/SOAP (local/staging uniquement) :
./bin/sec-audit --dast-api http://localhost:8000/openapi.json --dast-api-format openapi --llm agy /chemin/vers/mon-repo
```
Les alertes ZAP sont automatiquement fusionnées dans `findings-compact.json`, `audit-report.html` et `AUDIT_REPORT.html` (catégorie `DAST (ZAP)`), et les rapports détaillés `zap-baseline.html` / `zap-api.html` sont conservés dans `.audit-report/`.

### 3. Lancer uniquement la phase déterministe (0 token, sans LLM)
```bash
./bin/sec-audit /chemin/vers/mon-repo
```
Options utiles :
* `--offline` : exécution 100 % hors ligne pour le scan Docker (`--network none` + Trivy `--offline-scan --skip-db-update`).
* `--out /chemin/sortie` : personnaliser le dossier de sortie (par défaut `<repo>/.audit-report`).
* `--custom-rules /chemin/rules` : monter des règles Opengrep métier supplémentaires.
* `--severity HIGH,CRITICAL` : filtrer les sévérités Trivy (défaut : `HIGH,CRITICAL`).
* `--update-db` : reconstruire/mettre à jour la base Trivy et les règles communautaires (`--build --no-cache`).

Si vous invoquez les skills [skills/01-triage-sast.md](skills/01-triage-sast.md) et [skills/02-business-logic.md](skills/02-business-logic.md) manuellement en mode interactif, consolidez ensuite le rapport final via :
```bash
./bin/sec-audit --finalize /chemin/vers/mon-repo
```
Ouvrez `.audit-report/AUDIT_REPORT.html` dans n'importe quel navigateur (aucune connexion Internet requise).

---

## Livrables produits dans `.audit-report/`

| Fichier | Rôle |
| :--- | :--- |
| `gitleaks.sarif`, `trivy.sarif`, `opengrep.sarif` | Rapports bruts standards **SARIF 2.1.0** (compatibles DefectDojo / GitHub Code Scanning). |
| `sbom.cdx.json` | Inventaire logiciel **CycloneDX** avec vulnérabilités (conformité CRA / Dependency-Track). |
| `findings-compact.json` | Findings normalisés, dédoublonnés, avec extraits courts et secrets masqués (entrée LLM). |
| `SUMMARY.md` & `audit-report.html` | Synthèse immédiate post-scan (HTML autonome, zéro CDN). |
| `TRIAGE.md` & `LOGIC_AUDIT.md` | Analyses produites par les skills LLM. |
| `llm-metrics.json` | Suivi des tokens (`input`/`output`/`cache`/`total`), durées, coûts et `conversation_id` (utilisé par `--resume`). |
| `sec-audit.db` & `issues-state.json` | Base SQLite locale + export JSON du suivi d'issues (historique des runs, empreintes, hashs multi-fichiers, statuts `NEW`/`FIXED`/`FALSE_POSITIVE`). |
| `AUDIT_REPORT.md` & `AUDIT_REPORT.html` | Rapport final consolidé avec bandeau Delta + encart tokens/durée/coût (après `--finalize` ou fin des phases LLM). |

---

## Sécurité & bonnes pratiques de stockage

### Protection intégrée pendant l'audit
* **Dépôt monté en lecture seule (`:ro`)** : la Phase 1 Docker et les Phases 2/3 LLM (`--sandbox` + `write_file(*)` bloqué sur `agy`, `--allowedTools Read,Glob,Grep` sur `claude`) ne modifient aucun fichier du dépôt audité.
* **Masquage des secrets** : Gitleaks tourne toujours avec `--redact`, `normalize.py` ne lit jamais le contenu des fichiers sur les alertes `secret` (`[REDACTED]`), et les skills interdisent d'afficher toute valeur brute de secret.

### Faut-il pousser `.audit-report/` (JSON / SQLite) dans Git ?

* **Dépôt PUBLIC — Non, jamais.**  
  Même sans secrets bruts, `.audit-report/` (`sec-audit.db`, `issues-state.json`, `LOGIC_AUDIT.md`, `sbom.cdx.json`, `*.sarif`) expose la liste exacte des vulnérabilités encore ouvertes (`fichier:ligne`), des CVE non patchées et des faiblesses d'architecture avant remédiation. Ajoutez impérativement `.audit-report/` au `.gitignore`.
* **Dépôt PRIVÉ — Déconseillé pour `.db` et les rapports complets.**
  * Ne commitez pas `sec-audit.db` (fichier binaire source de conflits Git et de gonflement d'historique) ni les `*.sarif` / `AUDIT_REPORT.html` (volumineux, régénérables, risqués si le dépôt est partagé avec des tiers ou rendu public plus tard).
  * `issues-state.json` ne contient aucun secret brut mais liste les failles ouvertes : ne le versionnez en privé que si tous les lecteurs du dépôt sont autorisés à voir l'état de sécurité en cours.

### Pattern recommandé (local et CI/CD)
1. Ajouter `.audit-report/` dans le `.gitignore` du dépôt audité.
2. **En local** : conserver `.audit-report/sec-audit.db` sur le poste (ou isoler complètement le dépôt via `--out ~/audits/<repo>`).
3. **En CI/CD** : restaurer `sec-audit.db` depuis le **cache ou artifact CI privé** du run précédent (`sec-audit --db ./ci-cache/sec-audit.db ...`), puis publier `sec-audit.db`, `AUDIT_REPORT.html`, `sbom.cdx.json` et `*.sarif` comme **artifacts CI privés** (et/ou ingérer les `.sarif` dans GitHub Code Scanning / OWASP DefectDojo).

---

## Documentation projet

* Plan et suivi : [doc/tasks.md](doc/tasks.md)
* Décisions d'architecture et sources officielles : [doc/adr.md](doc/adr.md)
