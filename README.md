# `sec-audit` — Audit de sécurité applicative clé en main (< 1h)

`sec-audit` est un toolkit d'audit de sécurité **all-in-one** conçu pour qu'un développeur ou un ingénieur DevSecOps puisse auditer n'importe quel dépôt local en **une commande**, sans rien installer sur son poste (hormis Docker), et obtenir un rapport complet en **moins d'une heure**.

Il combine :
1. **Une phase déterministe conteneurisée (0 token, ~2 à 5 min)** :
   * **Gitleaks** (`git` / `dir` avec `--redact`) → secrets dans l'historique ou les fichiers, sans jamais exposer la valeur brute.
   * **Trivy** (`vuln,misconfig,license` + **SBOM CycloneDX**) → CVE dépendances, IaC (Dockerfile, Terraform, Kubernetes), licences et SBOM prêt pour la conformité CRA.
   * **Opengrep** (`opengrep-rules` filtré sécurité + règles custom haute valeur : CWE-532 logs, anti-injection de prompt CWE-1427, **pipelines CI/CD** GitHub Actions/Azure, **supply chain dépôt**, **misconfigs frameworks**) → SAST multi-langages hors ligne.
   * **Normaliseur SARIF + Atteignabilité SCA déterministe (`D6.3` / `R10`) + Générateur HTML autonome (`D7`)** → `findings-compact.json` (l'atteignabilité `imported`/`not_imported`/`unknown` est fournie comme **indication** sans jamais masquer ni rétrograder une CVE critique sous `LOW`), `surface.json` (Express/NestJS, Spring, FastAPI/Flask/Django, **C# / ASP.NET Core**), `candidates.json`, `coverage.json`, rapports `.sarif`, `sbom.cdx.json`, `SUMMARY.md` et `audit-report.html` (zéro CDN).
2. **Une phase agentique structurée (LLM via skills, sur copie assainie R6, parallèle et cachée en SQLite R5)** :
   * [skills/03-verify-candidates.md](skills/03-verify-candidates.md) → vérification parallèle des candidats D4 avec validation de trace sur disque (`role: mitigation` obligatoire pour `REFUTED`, bissection automatique des lots en échec R3) → `verified-candidates.json`.
   * [skills/01-triage-sast.md](skills/01-triage-sast.md) → triage Vrai/Faux positif et reachability CVE → `TRIAGE.md`.
   * [skills/02-business-logic.md](skills/02-business-logic.md) → revue de logique métier guidée par `surface.json` (lots de ≤ 10 endpoints priorisés + checklist fermée 7 points + passe transverse `global-config`) → `logic-audit.json` + synthèse courte `LOGIC_AUDIT.md` (≤ 10 lignes).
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

`sec-audit` pilote directement votre agent LLM en mode headless (`agy`, `claude -p`, `opencode`, ou commande personnalisée), capture `TRIAGE.md` et `LOGIC_AUDIT.md`, puis génère automatiquement `AUDIT_REPORT.html` et `AUDIT_REPORT.md` :

```bash
# Avec Antigravity CLI (agy -p --sandbox + liste blanche de commandes de lecture)
./bin/sec-audit --llm agy /chemin/vers/mon-repo

# Avec Claude Code (claude -p --restricted --strict-mcp-config --allowedTools "Read,Glob,Grep")
./bin/sec-audit --llm claude /chemin/vers/mon-repo

# Auto-détection du CLI restreint disponible sur le poste (agy -> claude ; n'inclut jamais opencode)
./bin/sec-audit --llm auto /chemin/vers/mon-repo

# Avec OpenCode (choix explicite uniquement — non garanti lecture seule, voir section Sécurité)
./bin/sec-audit --llm opencode /chemin/vers/mon-repo

# Avec une CLI personnalisée (lit le prompt sur stdin ou via {prompt_file} — aucune restriction appliquée)
./bin/sec-audit --llm-cmd "gemini -p" /chemin/vers/mon-repo
```

Options LLM utiles :
* `--llm-model MODEL` : force le modèle (`--model` pour `agy`/`claude`, `-m` pour `opencode`). Exemples `agy` : `gemini-4-carbon-medium`, `gemini-4-neon-high`, `claude-sonnet-5-5-medium`.
* `--llm-effort LEVEL` : niveau de raisonnement pour `agy` (`low`, `medium`, `high`, `xhigh`, `max`).
* `--llm-timeout 15m` : timeout par phase LLM (défaut : `15m`).
* `--llm-jobs 4` : nombre de lots exécutés en parallèle pour la vérification D4 et la revue logique guidée D5 (défaut : `4`).
* `--max-candidates 400` : plafond de candidats priorisés dans `candidates.json` (défaut : `400` ; tout candidat non vérifié apparaît dans la section dédiée du rapport avec sa raison).
* `--time-budget 30m` : budget de temps global (R4, aligné ADR-013 `15–45 min`) partagé entre la vérification D4 et la revue logique D5 ; ce qui dépasse le budget est reporté en `unverified`/`skipped: time_budget`.
* `--logic-time-budget SEC` : budget de temps spécifique (en secondes) pour la revue guidée D5.
* `--resume` : **reprise automatique** (saute uniquement les phases dont le `run_id` correspond au run courant, et reprend une conversation `agy`/`claude` interrompue via son `conversation_id`/`session_id`).
* `--resume-verify` : relance uniquement la vérification des candidats encore non vérifiés (R1) via le cache SQLite, puis reconsolide le rapport.
* `--llm-only` : ignore la Phase 1 Docker si `findings-compact.json` existe déjà, et relance uniquement les phases LLM + consolidation finale.
* `--skip-verify` / `--skip-triage` / `--skip-logic` : ignorer sélectivement la vérification D4, la Phase 2 ou la Phase 3.
* `--require-llm` : fait échouer la commande avec le code `4` si une phase LLM échoue (par défaut, un échec LLM émet un avertissement et poursuit vers la consolidation et le gate).
* `--dry-run-llm` : afficher les commandes CLI exactes sans appeler le LLM.

### Gate CI (fail-closed) & codes de sortie

Par défaut, `sec-audit` fonctionne en mode **fail-closed** sur les scanners déterministes : si un scanner échoue (`error`) ou ne produit pas son SARIF (`missing`), la commande retourne le code `3` (sauf avec `--allow-scanner-failure`).

```bash
# Bloquer la CI sur toute nouvelle vulnérabilité >= HIGH ou tout secret actif
./bin/sec-audit --offline --fail-on new:HIGH,secret:any /chemin/vers/mon-repo

# Bloquer sur toute issue active >= MEDIUM (hors décisions humaines FALSE_POSITIVE / ACCEPTED_RISK)
./bin/sec-audit --offline --fail-on open:MEDIUM /chemin/vers/mon-repo
```

Spécifications `--fail-on SPEC` (séparées par des virgules, défaut `none`) :
* `new:<SEV>` : issues `NEW` ou `REOPENED` de sévérité ≥ `<SEV>` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
* `open:<SEV>` : toute issue active de sévérité ≥ `<SEV>`.
* `secret:any` : tout secret actif.
* Seule une **décision humaine** (`sec-audit issues set ... --status FALSE_POSITIVE|ACCEPTED_RISK`) exempte une issue du gate ; un faux positif suggéré par le LLM (`LLM_FALSE_POSITIVE`) n'exempte jamais une issue.

| Code de sortie | Signification |
| :---: | :--- |
| `0` | Audit OK (scanners valides et gate `--fail-on` passé) |
| `1` | Gate CI échoué (`--fail-on`, détails dans `.audit-report/gate.json`) |
| `2` | Erreur d'usage (option invalide, `--fail-on` malformé, date `--expires` invalide) |
| `3` | Échec ou absence d'un scanner déterministe (fail-closed, désactivable via `--allow-scanner-failure`) |
| `4` | Échec d'une phase LLM (uniquement si `--require-llm` est activé ; sinon simple avertissement) |
| `130` | Interruption utilisateur (`Ctrl+C`) |

### Exclusions de fichiers non pertinents
* **`.gitignore` respecté par défaut** : Opengrep (y compris sur les sous-modules Git), Trivy, Gitleaks `dir` et le suivi de hashs `issue_db` honorent automatiquement le `.gitignore` du dépôt (désactivable ponctuellement via `--no-gitignore`).
* **Exclusions génériques par défaut** : `node_modules`, `vendor`, `dist`, `dev-dist`, `build`, `target`, `coverage`, `.venv`, `.next`, `bin`, `obj`, `.audit-report`, `*.min.js`, `*.bundle.js` et `*.map` (les lockfiles restent scannés par Trivy pour le SCA/SBOM).
* **Complément par projet** : ajoutez un fichier `.sec-auditignore` à la racine du dépôt (un motif ou glob par ligne, commentaires `#` acceptés) pour exclure des dossiers commités mais bruités.

### Base vivante des issues (SQLite + JSON, delta & suivi multi-fichiers)
À chaque scan, `sec-audit` synchronise automatiquement les findings dans une base SQLite légère (`.audit-report/sec-audit.db`, surchargeable via `--db PATH` pour réutilisation en artifact CI) et exporte un instantané lisible `.audit-report/issues-state.json` :
* **Empreintes stables** (`fingerprint` SHA-256 résilient aux décalages de lignes).
* **Cycle de vie automatique** : `NEW`, `OPEN`, `REOPENED`, `FIXED` (auto-clôturée si le scanner a tourné), `FALSE_POSITIVE`, `ACCEPTED_RISK`, `NEEDS_RECHECK`.
* **Boucle Phase 2 → BDD → HTML (résistante aux injections de prompt)** : lors de la consolidation (`--finalize` ou fin des phases LLM), `TRIAGE.md` est vérifié par `run_id` et apparié par `fingerprint` stable (jamais appliqué s'il date d'un run précédent). Un verdict LLM `FAUX_POSITIF` ou `NON_ATTEIGNABLE` exige un champ `evidence` vérifié de façon déterministe sur disque (sinon rétrogradé en `A_CONFIRMER`). Un `FAUX_POSITIF` LLM reste une **suggestion** (`triage_status = LLM_FALSE_POSITIVE`, le `status` reste actif) : les alertes `< HIGH` peuvent être masquées par défaut dans `AUDIT_REPORT.html`, tandis que les `HIGH`/`CRITICAL` restent **visibles** (badge `FP suggéré par LLM : à confirmer`) et comptent pour le gate tant qu'un humain ne les a pas confirmées via `sec-audit issues set ... --status FALSE_POSITIVE`. Les alertes `NON ATTEIGNABLE` avec purge recommandée restent toujours visibles (`HYGIÈNE / PURGE`).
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
| `scan-manifest.json` | Manifeste d'exécution Phase 1 : codes de sortie, durées, versions/digests épinglés, `rules_ref`, exclusions et `files_in_error` Opengrep. |
| `gate.json` | Résultat structuré de l'évaluation du gate CI (`--fail-on`) et du contrôle fail-closed. |
| `sbom.cdx.json` | Inventaire logiciel **CycloneDX** avec vulnérabilités (conformité CRA / Dependency-Track). |
| `findings-compact.json` | Findings `detect` normalisés (haute/moyenne confiance + custom + secrets/SCA/IaC), dédoublonnés, avec secrets masqués. |
| `surface.json` | Cartographie déterministe auto-détectée (langages, frameworks, endpoints, `auth`, `id_params`, sinks dangereux). |
| `candidates.json` | Pistes `audit`/confiance `LOW` + sinks non couverts, priorisés (`auth: absent` → `sink` → CWE), destinés à la vérification D4. |
| `verified-candidates.json` | Verdicts structurés D4 (`CONFIRMED` / `UNCERTAIN` / `REFUTED`) avec trace vérifiée sur disque et sévérité en contexte. |
| `logic-audit.json` | Résultats structurés D5 : checklist 7 points par endpoint, passe transverse `global-config` et constats `logic` validés sur disque. |
| `coverage.json` | Carte de couverture (endpoints revus/ignorés, candidats vérifiés/écartés, langages sans règles, erreurs de parsing, lots LLM). |
| `SUMMARY.md` & `audit-report.html` | Synthèse immédiate post-scan (HTML autonome, zéro CDN). |
| `TRIAGE.md` & `LOGIC_AUDIT.md` | Triage Phase 2 et synthèse exécutive courte Phase 3 (≤ 10 lignes + tableau de constats, liés au `run_id` courant ; versions précédentes archivées dans `previous/`). |
| `llm-metrics.json` | Suivi des tokens (`input`/`output`/`cache`/`total`), durées, coûts et `conversation_id` (utilisé par `--resume`). |
| `sec-audit.db` & `issues-state.json` | Base SQLite locale + export JSON du suivi d'issues (historique des runs, empreintes, hashs multi-fichiers, statuts `NEW`/`FIXED`/`FALSE_POSITIVE`). |
| `AUDIT_REPORT.md` & `AUDIT_REPORT.html` | Rapport final orienté détection (en-tête sévérité en contexte + couverture en 1 ligne, failles confirmées avec chemins de preuve cliquables, section `À confirmer`, regroupement des mises à jour SCA + hygiène, **carte de couverture obligatoire**, annexes `detect` et traçabilité). |
| `.gitignore` | Créé automatiquement (`*`) dans `.audit-report/` pour éviter tout commit accidentel. |

---

## Sécurité & bonnes pratiques de stockage

### Protection intégrée pendant l'audit & limites réelles par adaptateur LLM
* **Phase 1 déterministe** : le dépôt est monté en lecture seule (`:ro`) dans Docker ; toutes les images (`trivy`, `gitleaks`, `python:3.12-slim`, `zaproxy`), le binaire Opengrep (`sha256sum -c`) et `opengrep-rules` (SHA de commit) sont **épinglés** pour protéger la chaîne d'approvisionnement.
* **Masquage des secrets** : Gitleaks tourne avec `--redact`, `normalize.py` classe en `secret` les règles contenant `password`/`token`/`credential`/`hardcoded` ou CWE-798/259/321 (jamais lus sur disque), et applique un masqueur (`redact_snippet`) sur tous les autres snippets (affectations littérales sensibles, clés AWS/GitHub/Slack/PEM, chaînes haute entropie ≥ 20 car.).
* **Résistance aux injections de prompt** : la règle custom `rulesets/custom/prompt-injection-comments.yaml` (CWE-1427) détecte les commentaires ciblant un relecteur automatisé, et un faux positif LLM ne peut jamais supprimer une issue `HIGH`/`CRITICAL` ni contourner `--fail-on`.
* **Garanties réelles des adaptateurs LLM (Phases 2 & 3)** :

| Adaptateur | Confinement appliqué par `sec-audit` | Limites connues |
| :--- | :--- | :--- |
| **`claude`** | Exécution dans une **copie temporaire assainie indépendante en lecture seule (`0o444`, sans liens physiques, sans `.git/`, sans fichiers sensibles, tous fichiers texte rédigés ligne à ligne 1:1 — R6)** + `--restricted --strict-mcp-config --allowedTools Read,Glob,Grep` + `--settings` refusant les fichiers de secrets. Traces validées sur le dépôt réel. | Dépend de la prise en charge des flags par la version locale de Claude Code. |
| **`agy`** | Exécution dans une **copie temporaire assainie indépendante en lecture seule (`0o444`, sans liens physiques — R6)** + `--sandbox` (isolation réseau) + `--settings` éphémère : `write_file(*)`, `read_url(*)` et `read_file` sur secrets refusés ; liste blanche stricte (`rg`, `grep`, `ls`, `wc`, `git ls-files`), refus `git log`/`git show`/`rg -u`/`--unrestricted`/`--no-ignore`/`cat`/`head`/`tail`/`find`, flags dangereux et redirections/subshells. | L'isolation en écriture repose sur les fichiers `0o444` de la copie temporaire (jamais liée au dépôt réel) et les règles de permission d'`agy`. |
| **`opencode`** | Exclu de `--llm auto`. Avertissement explicite + injection best-effort de `OPENCODE_CONFIG_CONTENT` (`edit`/`bash`/`shell`/`webfetch` à `deny`). | **Non garanti lecture seule** : peut charger la configuration locale du dépôt audité ; à éviter sur un dépôt non fiable. |
| **`--llm-cmd`** | **Aucune restriction** appliquée par `sec-audit`. | L'utilisateur est responsable du confinement de sa commande personnalisée. |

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

## Banc de détection & résultats

`sec-audit` inclut un banc de mesure reproductible ([bench/run_bench.py](bench/run_bench.py), [bench/score.py](bench/score.py)) pour évaluer le rappel, la précision, la stabilité et la durée sans exécuter les applications cibles.

### Cibles & cas de test épinglés

| Cible | Dépôt / source | Stack | Vérité terrain | Rôle & remarques |
| :--- | :--- | :--- | :--- | :--- |
| **`juice-shop`** | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (`2ce4a9b3f6`) | TypeScript / Express / Sequelize | [juice-shop.json](bench/ground_truth/juice-shop.json) (12 failles) | SQLi, IDOR, Open Redirect, Path Traversal, SSRF, Code Injection, XXE, NoSQLi. |
| **`crapi`** | [OWASP crAPI](https://github.com/OWASP/crAPI) (`4f7d4cb8cb`) | Java Spring / Python Django / Go | [crapi.json](bench/ground_truth/crapi.json) (8 failles) | BOLA/IDOR multi-services, SSRF, Command Injection, NoSQLi (service Go non cartographié par D2). |
| **`nodegoat`** | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) (`c5cb68a708`) | JavaScript / Express / MongoDB | [nodegoat.json](bench/ground_truth/nodegoat.json) (6 failles) + [pré-adjudication](bench/adjudication/nodegoat.json) | `eval()` RCE, NoSQLi `$where`, IDOR, SSRF, BFLA, XSS. Pré-adjudication TP/FP assistée par agent (en attente de validation humaine). |
| **`synthetic-app`** | [bench/synthetic_app/](bench/synthetic_app/) (local) | JavaScript Express + GitHub Actions | [synthetic-app.json](bench/ground_truth/synthetic-app.json) (5 failles + 2 endpoints sains) | Smoke-test synthétique écrit par l'agent (IDOR, BFLA, SQLi, SSRF, injection CI/CD GHA). Ne remplace pas une cible externe non contaminée. |
| **`dotnet-aspnet`** *(fixtures D2)* | [tests/fixtures/inventory/dotnet-aspnet/](tests/fixtures/inventory/dotnet-aspnet/) | C# / ASP.NET Core | Validé en CI unitaire ([test_p2_and_dotnet.py](tests/test_p2_and_dotnet.py)) | Minimal APIs, `MapGroup().RequireAuthorization()`, MVC `[Route("api/[controller]")]`, `[Authorize]` de classe, `async Task<IActionResult>`, `[AllowAnonymous]`. |

### Ce qui est trouvé (mesures actuelles)

Les métriques distinguent le **rappel strict (`@CONFIRMED`, ±3 lignes, classe exacte, sink uniquement)**, le **rappel souple** (±10 lignes, classes proches), et le **rappel si tout était vérifié** (plafond incluant les candidats Phase 1 non encore vérifiés par le LLM). Historique complet et comptes par règle dans [bench/RESULTS.md](bench/RESULTS.md).

| Cible | Mode | Rappel strict (`@CONFIRMED`) | Rappel si tout vérifié | Ce qui est détecté / observé | Durée |
| :--- | :---: | :---: | :---: | :--- | :---: |
| **`synthetic-app`** | Complet (`agy`, 2 runs) | **5/5** (100.0 %) | 5/5 | `cicd_injection` 1/1, `idor` 1/1, `missing_authz` 1/1, `sqli` 1/1, `ssrf` 1/1 ; **Jaccard = 0.8571** ; **0/6 lots en échec** ; les 2 endpoints sains réfutés (`REFUTED=2`). | 391.6 s |
| **`juice-shop`** | Phase 1 seule | **2/12** (16.7 %) | **8/12** (66.7 %) | Phase 1 détecte directement les 2 SQLi (`routes/login.ts`, `routes/search.ts`) et remonte 6 autres failles en candidats (code injection, path traversal, open redirect, etc.) ; 29 alertes code (0 FP prompt-injection). | 42.9 s |
| **`nodegoat`** | Complet (`agy`, 2 runs) | **4/6** (66.7 %) *(souple : **6/6**, 100.0 %)* | 6/6 (100.0 %) | Détecte `code_injection` 1/1, `missing_authz` 1/1, `nosqli` 1/1, `ssrf` 1/1 en strict (+ `idor` et `xss` en souple) ; **Jaccard = 0.8944** ; **1/27 lot en échec (3.7 %)** ; 53/54 candidats vérifiés (`CONFIRMED=13`, `REFUTED=7`, `UNCERTAIN=33` dont 31 sur `package-dependencies-check` rejetant `package-lock.json` comme mitigation R5) ; 100 % (49/49) sur pré-adjudication agent. | 825.5 s |
| **`crapi`** | Phase 1 seule | **0/8** (0.0 %) | 1/8 (12.5 %) | Les 8 failles cibles sont majoritairement logique métier/BOLA et multi-fichiers (nécessitent les phases LLM D4/D5) ; 137 alertes code après déduplication GHA et exclusion Spring CSRF stateless. | 15.1 s |

### Reproduire le banc localement

```bash
# Phase 1 déterministe seule sur les 4 cibles (~75s, 0 token)
python3 bench/run_bench.py --phase1-only --cache-dir /tmp/sec-audit-bench

# Run complet avec LLM + stabilité Jaccard (2 runs) sur une cible
python3 bench/run_bench.py --full --llm agy --repeat 2 --targets nodegoat --cache-dir /tmp/sec-audit-bench --append-results
```

---

## Documentation projet & Licence

* Plan et suivi : [doc/tasks.md](doc/tasks.md)
* Décisions d'architecture et sources officielles : [doc/adr.md](doc/adr.md)
* Licence : [MIT](LICENSE)
