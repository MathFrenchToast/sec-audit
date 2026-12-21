# Banc de mesure de la détection — `sec-audit` (`bench/`, D0)

Ce dossier permet de mesurer **objectivement** le rappel par classe de faille, la précision des findings confirmés, le volume de bruit affiché, la durée et le coût LLM avant/après chaque évolution d'architecture (`D2` à `D7`).

> **Sécurité** : les dépôts cibles ne sont **jamais exécutés ni installés** (`npm install`/`pip install` interdits). Ils sont uniquement clonés en lecture seule (`--depth 1`) sur un commit épinglé dans un dossier temporaire.

---

## Prérequis

* Docker + image locale construite (`./bin/sec-audit --build` → `sec-audit:local`).
* Python 3.12+ (bibliothèque standard uniquement).
* *(Optionnel pour `--full`)* Une CLI LLM configurée (`agy` ou `claude`).

---

## Utilisation

```bash
# 1. Mesure Phase 1 déterministe (0 token, ~1 à 2 min pour les 3 cibles OWASP)
python3 bench/run_bench.py --phase1-only --append-results

# 2. Mesure ciblée sur Juice Shop avec cache de clones réutilisable
python3 bench/run_bench.py --phase1-only --targets juice-shop --cache-dir /tmp/sec-audit-bench-cache

# 3. Mesure complète avec LLM (coût estimé : ~0,50 $ à 2,00 $ sur Juice Shop selon modèle)
python3 bench/run_bench.py --full --targets juice-shop --llm agy --append-results

# 4. Scoring direct d'un findings-compact.json existant
python3 bench/score.py --findings /chemin/.audit-report/findings-compact.json \
                       --ground-truth bench/ground_truth/juice-shop.json --json
```

---

## Cibles vérifiées (`targets.json`)

| Cible | Langages | Licence | Taille dépôt | Commit épinglé | Rôle |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **OWASP Juice Shop** | TS / JS | MIT | ~323 Mo (shallow < 35 Mo) | `2ce4a9b3fe` | Rappel SAST + logique (SQLi, IDOR, SSRF, Path Traversal, XXE, eval/RCE, NoSQLi) |
| **OWASP crAPI** | Java / Python / Go | Apache-2.0 | ~9,5 Mo | `4f7d4cb8cb` | Rappel API / BOLA / SSRF / Command Injection / NoSQLi |
| **OWASP NodeGoat** | JS | Apache-2.0 | ~9,2 Mo | `c5cb68a708` | Rappel Express/MongoDB (`eval`, `$where`, IDOR, SSRF, Authz, XSS) |
| **OWASP Benchmark Java** | Java | GPL-2.0 | ~76 Mo | `86d670ff5e` | Précision SAST uniquement (désactivé par défaut, jamais vendored) |

---

## Proposition de 12 avis GHSA réels à valider (`[DÉCISION MAINTENEUR]`)

Pour compléter les applications volontairement vulnérables par des **CVE réelles rejouées sur le commit parent du correctif** (taille réaliste, focus IDOR/Authz, Injection, SSRF, Path Traversal en JS/TS, Python et Java), voici une proposition de 12 avis à valider :

| # | Projet | Écosystème | Classe visée | CWE | Justification |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **Strapi** (`strapi/strapi`) | JS/TS | IDOR / Broken Authz | CWE-639 / CWE-863 | API REST/GraphQL réaliste avec middlewares & contrôleurs multi-fichiers |
| 2 | **Directus** (`directus/directus`) | TS | SSRF / Path Traversal | CWE-918 / CWE-22 | Import d'URL et gestion de fichiers, surface API riche |
| 3 | **Gitea / Forgejo** ou **Cal.com** (`calcom/cal.com`) | TS (Next.js) | IDOR / BFLA | CWE-639 / CWE-285 | Routes API Next.js / tRPC représentatives d'apps SaaS modernes |
| 4 | **n8n** (`n8n-io/n8n`) | TS | Command / Code Injection | CWE-94 / CWE-78 | Évaluation dynamique et workflows multi-étapes |
| 5 | **Express / NestJS** (ex. `Outline` `outline/outline`) | TS | SSRF / Authz | CWE-918 / CWE-863 | Application Express/Koa de taille moyenne, webhooks & permissions |
| 6 | **MLflow** (`mlflow/mlflow`) | Python | Path Traversal | CWE-22 | API Flask/FastAPI, failles historiques de résolution de chemin d'artefacts |
| 7 | **Saleor** (`saleor/saleor`) | Python (Django) | IDOR / Permissions | CWE-639 / CWE-863 | Application Django/GraphQL réaliste avec logique métier e-commerce |
| 8 | **Superset** (`apache/superset`) | Python (Flask) | SQLi / SSRF / Authz | CWE-89 / CWE-918 | Backend Flask complexe, requêtes dynamiques et RBAC |
| 9 | **NetBox** (`netbox-community/netbox`) | Python (Django) | Missing Authz / XSS | CWE-862 / CWE-79 | Vues Django classiques + DRF API |
| 10 | **Keycloak** ou **Spring PetClinic / Shopizer** (`shopizer-ecommerce/shopizer`) | Java (Spring) | IDOR / SQLi | CWE-639 / CWE-89 | Contrôleurs Spring Boot + services JPA réalistes |
| 11 | **Apache OFBiz** ou **JeecgBoot** (`jeecgboot/JeecgBoot`) | Java (Spring) | SQLi / Auth Bypass | CWE-89 / CWE-287 | Nombreux endpoints Spring annotés (`@RequestMapping`) |
| 12 | **Grafana** (`grafana/grafana`) ou **Mattermost** | Go / TS | Path Traversal / SSRF | CWE-22 / CWE-918 | Proxy backend HTTP et plugins |

*(Une fois la sélection validée, les commits parents exacts et identifiants GHSA seront épinglés dans `bench/targets.json` et `bench/ground_truth/ghsa-*.json`.)*
