# Historique des mesures — Banc de détection `sec-audit` (D0)

## Run 2026-12-20 18:10 UTC — commit `a7fe24e` (`phase1-only`)

_Ligne de base Phase 1 déterministe (commit a7fe24e + J0)_

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **6/12** (50.0%) | 5.1% (11/216) | 432 | 40.6s | 0 (Phase 1) | `code_injection` 2/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 1/1, `path_traversal` 1/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0.0% (0/176) | 530 | 14.7s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **1/6** (16.7%) | 11.1% (6/54) | 142 | 8.1s | 0 (Phase 1) | `code_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| **TOTAL** | **7/26** (26.9%) | **3.8%** (17/446) | 1104 | 63.4s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (6 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (5 manquées) : `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)

---

## Run 2026-12-20 18:19 UTC — commit `a7fe24e` (`phase1-only`)

_Jalon J3 / D2 : cartographie surface.json + auto-détection stack (rappel routes Juice Shop 111/111 = 100 %, +4s)_

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **6/12** (50.0%) | 5.1% (11/216) | 432 | 58.3s | 0 (Phase 1) | `code_injection` 2/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 1/1, `path_traversal` 1/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0.0% (0/176) | 530 | 15.9s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **1/6** (16.7%) | 11.1% (6/54) | 142 | 10.6s | 0 (Phase 1) | `code_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| **TOTAL** | **7/26** (26.9%) | **3.8%** (17/446) | 1104 | 84.8s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (6 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (5 manquées) : `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)

---

## Run 2026-12-21 15:23 UTC — commit `141e5b7` (`phase1-only`)

_Jalon J4 / D3+D4 : profil detect seul en Phase 1 + candidates.json (audit/LOW + sink-inventory)_

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 6.1% (2/33) | 249 | 42.6s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0.0% (0/108) | 462 | 15.6s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **0/6** (0.0%) | 0.0% (0/5) | 93 | 8.4s | 0 (Phase 1) | `code_injection` 0/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| **TOTAL** | **2/26** (7.7%) | **1.4%** (2/146) | 804 | 66.6s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (6 manquées) : `ng-01` (code_injection, `app/routes/contributions.js`), `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)

---

## Run 2026-12-21 20:57 UTC — commit `1203587` (`phase1-only`)

_Jalon J5 / D5 : revue logique métier guidée par surface.json (lots D5 prêts : Juice Shop 32 lots, crAPI 8 lots, NodeGoat 4 lots)_

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 6.1% (2/33) | 249 | 43.2s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0.0% (0/108) | 462 | 15.7s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **0/6** (0.0%) | 0.0% (0/5) | 93 | 8.7s | 0 (Phase 1) | `code_injection` 0/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| **TOTAL** | **2/26** (7.7%) | **1.4%** (2/146) | 804 | 67.6s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (6 manquées) : `ng-01` (code_injection, `app/routes/contributions.js`), `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)

---

## Run 2026-12-21 21:23 UTC — commit `94c8e18` (`full`, `--llm agy`, cible `nodegoat`)

_Essai réel J5+J6 (Phase 1 + D4 + Triage + D5 guidé + rapport D7) sur NodeGoat : 20/20 endpoints revus (0 échec D5), 33/57 candidats vérifiés D4 (16 CONFIRMED, 17 REFUTED, 3 lots échoués), 6/6 failles vérité terrain détectées (dont IDOR, Missing Authz, NoSQLi, SSRF, XSS multi-fichiers et RCE eval)._

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `nodegoat` | **6/6** (100.0%) | 25.0% (12/48) | 136 | 827s (~13m47s) | agy (D4 235s + D5 283s) | `code_injection` 1/1, `idor` 1/1, `missing_authz` 1/1, `nosqli` 1/1, `ssrf` 1/1, `xss` 1/1 |

### Failles manquées (`nodegoat` full)

- **`nodegoat`** : **aucune faille manquée (6/6 — +83,3 pts de rappel vs baseline Phase 1 `1/6`)**. Note : les autres constats confirmés sur NodeGoat correspondent à de vraies vulnérabilités additionnelles hors sous-ensemble des 6 challenges vérité terrain (Open Redirect `/learn`, ReDoS `profile.js:61`, NoSQLi `/login` & `/signup`, CSRF global, mots de passe en clair `user-dao.js`, XSS stocké `memos`/`benefits`/`signup`/`layout`).

---

## Run 2026-12-22 14:13 UTC — commit `0001175` (`phase1-only`)

_Jalon J7 / D6.1-D6.4 : CI/CD, supply chain dépôt, atteignabilité SCA déterministe et misconfigs frameworks_

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 4.5% (2/44) | 261 | 40.5s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0.0% (0/180) | 534 | 15.6s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **0/6** (0.0%) | 0.0% (0/13) | 101 | 8.5s | 0 (Phase 1) | `code_injection` 0/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| **TOTAL** | **2/26** (7.7%) | **0.8%** (2/237) | 896 | 64.6s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (6 manquées) : `ng-01` (code_injection, `app/routes/contributions.js`), `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)

---

## Run 2026-12-23 11:09 UTC — commit `1561be9` (`phase1-only`)

_Priorité 1 (R1+R10+R3+R2) : taint ERROR en detect, candidats non vérifiés tracés, SCA sans masquage, mode strict + cible synthétique_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 2/12 (16.7%) | 8.7% (4/46) / **100.0%** (4/4) | — | 263 | 40.8s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0/8 (0.0%) | 0.0% (0/181) | — | 535 | 15.1s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **1/6** (16.7%) | 1/6 (16.7%) | 18.8% (3/16) / **100.0%** (3/3) | — | 104 | 8.6s | 0 (Phase 1) | `code_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| `synthetic-app` | **2/5** (40.0%) | 2/5 (40.0%) | 66.7% (2/3) / **100.0%** (2/2) | — | 3 | 7.0s | 0 (Phase 1) | `cicd_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `sqli` 1/1, `ssrf` 0/1 |
| **TOTAL** | **5/31** (16.1%) | 5/31 (16.1%) | **3.7%** (9/246) | — | 905 | 71.5s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (5 manquées) : `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)
- **`synthetic-app`** (3 manquées) : `syn-01` (idor, `routes/invoices.js`), `syn-02` (missing_authz, `routes/admin.js`), `syn-04` (ssrf, `routes/webhook.js`)

---

## Run 2026-12-23 11:20 UTC — commit `1561be9` (`phase1-only`)

_Vague 2 (R5+R6+R4+R7 .NET+R11) — Phase 1 multi-cibles_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 2/12 (16.7%) | 8.7% (4/46) | — | 263 | 42.7s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0/8 (0.0%) | 0.0% (0/180) | — | 534 | 14.6s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **1/6** (16.7%) | 1/6 (16.7%) | 18.8% (3/16) / **100.0%** (3/3) | — | 104 | 8.7s | 0 (Phase 1) | `code_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| `synthetic-app` | **2/5** (40.0%) | 2/5 (40.0%) | 66.7% (2/3) | — | 3 | 7.2s | 0 (Phase 1) | `cicd_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `sqli` 1/1, `ssrf` 0/1 |
| **TOTAL** | **5/31** (16.1%) | 5/31 (16.1%) | **3.7%** (9/245) | — | 904 | 73.2s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (5 manquées) : `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)
- **`synthetic-app`** (3 manquées) : `syn-01` (idor, `routes/invoices.js`), `syn-02` (missing_authz, `routes/admin.js`), `syn-04` (ssrf, `routes/webhook.js`)

### Comptes par règle (top 10 code/CI/CD — R11)

- **`juice-shop`** : `rules.custom.sec-audit.generic.prompt-injection-audit-comment`=14, `rules.custom.sec-audit.cicd.gha-unpinned-action`=7, `rules.community.javascript.express.security.injection.tainted-sql-string`=6, `rules.community.terraform.aws.security.aws-subnet-has-public-ip-address`=5, `rules.community.terraform.aws.security.insecure-load-balancer-tls-version`=5, `rules.community.yaml.github-actions.security.third-party-action-not-pinned-to-commit-sha`=3, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=3, `rules.community.javascript.sequelize.security.audit.express-sequelize-injection`=2, `rules.custom.sec-audit.supply-chain.npm-lifecycle-scripts`=1
- **`crapi`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=54, `rules.community.yaml.github-actions.security.third-party-action-not-pinned-to-commit-sha`=43, `rules.community.generic.nginx.security.request-host-used`=36, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=13, `rules.custom.sec-audit.python.tls-verify-disabled`=10, `rules.community.yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext`=10, `rules.community.dockerfile.security.missing-user`=6, `rules.custom.sec-audit.framework.python-debug-enabled`=2, `rules.custom.sec-audit.js.log-sensitive-variable`=2, `rules.community.python.django.security.injection.tainted-sql-string`=1
- **`nodegoat`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=6, `rules.community.html.security.plaintext-http-link`=5, `rules.community.javascript.lang.security.audit.code-string-concat`=3, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=2
- **`synthetic-app`** : `rules.community.yaml.github-actions.security.run-shell-injection`=1, `rules.custom.sec-audit.cicd.gha-script-injection`=1, `rules.community.javascript.express.security.injection.tainted-sql-string`=1

---

## Run 2026-12-23 11:34 UTC — commit `e1ceed7` (`full`)

_Vague 2 live (agy, repeat=2) — cible non contaminée synthetic-app_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `synthetic-app` | **5/5** (100.0%) | 5/5 (100.0%) | 71.4% (10/14) | 0.8571 | 14 | 391.6s | 37 743 tok | `cicd_injection` 1/1, `idor` 1/1, `missing_authz` 1/1, `sqli` 1/1, `ssrf` 1/1 |
| **TOTAL** | **5/5** (100.0%) | 5/5 (100.0%) | **71.4%** (10/14) | — | 14 | 391.6s | — | — |

### Failles manquées (baseline)

- **`synthetic-app`** : aucune faille manquée.

### Comptes par règle (top 10 code/CI/CD — R11)

- **`synthetic-app`** : `sink.sql_raw`=2, `logic.missing_authz`=2, `logic.other`=2, `rules.community.yaml.github-actions.security.run-shell-injection`=1, `rules.custom.sec-audit.cicd.gha-script-injection`=1, `rules.community.javascript.express.security.injection.tainted-sql-string`=1, `sink.http_outbound`=1, `rules.community.javascript.express.security.audit.express-check-csurf-middleware-usage`=1, `logic.idor`=1, `logic.sqli`=1

---

## Run 2026-12-23 11:36 UTC — commit `e1ceed7` (`phase1-only`)

_Post-validation fixes (R6 no-hardlink+redaction, R5 strict mitigation, R7 .NET idiomatique, R2 plafond+pré-adj, R11 dédup GHA+PI) — Phase 1_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Rappel si tout vérifié | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `juice-shop` | **2/12** (16.7%) | 2/12 (16.7%) | 8/12 (66.7%) | 13.8% (4/29) | — | 246 | 42.9s | 0 (Phase 1) | `code_injection` 0/2, `idor` 0/2, `nosqli` 0/1, `open_redirect` 0/1, `path_traversal` 0/2, `sqli` 2/2, `ssrf` 0/1, `xxe` 0/1 |
| `crapi` | **0/8** (0.0%) | 0/8 (0.0%) | 1/8 (12.5%) | 0.0% (0/137) | — | 491 | 15.1s | 0 (Phase 1) | `command_injection` 0/2, `idor` 0/4, `nosqli` 0/1, `ssrf` 0/1 |
| `nodegoat` | **1/6** (16.7%) | 1/6 (16.7%) | 2/6 (33.3%) | 18.8% (3/16) / **100.0%** (3/3, pré-adj. agent) | — | 104 | 8.5s | 0 (Phase 1) | `code_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `nosqli` 0/1, `ssrf` 0/1, `xss` 0/1 |
| `synthetic-app` | **2/5** (40.0%) | 2/5 (40.0%) | 3/5 (60.0%) | 66.7% (2/3) | — | 3 | 7.1s | 0 (Phase 1) | `cicd_injection` 1/1, `idor` 0/1, `missing_authz` 0/1, `sqli` 1/1, `ssrf` 0/1 |
| **TOTAL** | **5/31** (16.1%) | 5/31 (16.1%) | 14/31 (45.2%) | **4.9%** (9/185) | — | 844 | 73.6s | — | — |

### Failles manquées (baseline)

- **`juice-shop`** (10 manquées) : `js-03` (idor, `routes/basket.ts`), `js-04` (idor, `routes/order.ts`), `js-05` (open_redirect, `routes/redirect.ts`), `js-06` (path_traversal, `routes/fileServer.ts`), `js-07` (ssrf, `routes/profileImageUrlUpload.ts`), `js-08` (code_injection, `routes/userProfile.ts`), `js-09` (code_injection, `routes/b2bOrder.ts`), `js-10` (xxe, `lib/xml.ts`), `js-11` (path_traversal, `routes/fileUpload.ts`), `js-12` (nosqli, `routes/updateProductReviews.ts`)
- **`crapi`** (8 manquées) : `cr-01` (idor, `services/identity/src/main/java/com/crapi/controller/VehicleController.java`), `cr-02` (idor, `services/workshop/crapi/shop/views.py`), `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-04` (ssrf, `services/workshop/crapi/merchant/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-06` (command_injection, `services/identity/src/main/java/com/crapi/service/Impl/ProfileServiceImpl.java`), `cr-07` (command_injection, `services/identity/src/main/java/com/crapi/utils/BashCommand.java`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)
- **`nodegoat`** (5 manquées) : `ng-02` (nosqli, `app/data/allocations-dao.js`), `ng-03` (idor, `app/routes/allocations.js`), `ng-04` (ssrf, `app/routes/research.js`), `ng-05` (missing_authz, `app/routes/benefits.js`), `ng-06` (xss, `app/routes/profile.js`)
- **`synthetic-app`** (3 manquées) : `syn-01` (idor, `routes/invoices.js`), `syn-02` (missing_authz, `routes/admin.js`), `syn-04` (ssrf, `routes/webhook.js`)

### Santé LLM & Vérification (R1 / R3 / R5)

- **`juice-shop`** : candidats=238 (vérifiés=0, non vérifiés=238, CONFIRMED=0, UNCERTAIN=0, REFUTED=0) | lots LLM en échec=0/0 (0.0%)
- **`crapi`** : candidats=119 (vérifiés=0, non vérifiés=119, CONFIRMED=0, UNCERTAIN=0, REFUTED=0) | lots LLM en échec=0/0 (0.0%)
- **`nodegoat`** : candidats=54 (vérifiés=0, non vérifiés=54, CONFIRMED=0, UNCERTAIN=0, REFUTED=0) | lots LLM en échec=0/0 (0.0%)
- **`synthetic-app`** : candidats=6 (vérifiés=0, non vérifiés=6, CONFIRMED=0, UNCERTAIN=0, REFUTED=0) | lots LLM en échec=0/0 (0.0%)

### Comptes par règle (top 10 code/CI/CD — R11)

- **`juice-shop`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=7, `rules.community.javascript.express.security.injection.tainted-sql-string`=6, `rules.community.terraform.aws.security.aws-subnet-has-public-ip-address`=5, `rules.community.terraform.aws.security.insecure-load-balancer-tls-version`=5, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=3, `rules.community.javascript.sequelize.security.audit.express-sequelize-injection`=2, `rules.custom.sec-audit.supply-chain.npm-lifecycle-scripts`=1
- **`crapi`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=54, `rules.community.generic.nginx.security.request-host-used`=36, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=13, `rules.custom.sec-audit.python.tls-verify-disabled`=10, `rules.community.yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext`=10, `rules.community.dockerfile.security.missing-user`=6, `rules.custom.sec-audit.framework.python-debug-enabled`=2, `rules.custom.sec-audit.js.log-sensitive-variable`=2, `rules.community.python.django.security.injection.tainted-sql-string`=1, `rules.community.python.jwt.security.unverified-jwt-decode`=1
- **`nodegoat`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=6, `rules.community.html.security.plaintext-http-link`=5, `rules.community.javascript.lang.security.audit.code-string-concat`=3, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=2
- **`synthetic-app`** : `rules.community.yaml.github-actions.security.run-shell-injection`=1, `rules.custom.sec-audit.cicd.gha-script-injection`=1, `rules.community.javascript.express.security.injection.tainted-sql-string`=1

---

## Run 2026-12-23 15:20 UTC — commit `eb1a624` (`full`)

_Post-validation live (agy, repeat=2) — OWASP NodeGoat_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Rappel si tout vérifié | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `nodegoat` | **4/6** (66.7%) | 6/6 (100.0%) | 6/6 (100.0%) | 14.4% (14/97) / **100.0%** (49/49, pré-adj. agent) | 0.8944 | 185 | 825.5s | 109 713 tok | `code_injection` 1/1, `idor` 0/1, `missing_authz` 1/1, `nosqli` 1/1, `ssrf` 1/1, `xss` 0/1 |
| **TOTAL** | **4/6** (66.7%) | 6/6 (100.0%) | 6/6 (100.0%) | **14.4%** (14/97) | — | 185 | 825.5s | — | — |

### Failles manquées (baseline)

- **`nodegoat`** : aucune faille manquée.

### Santé LLM & Vérification (R1 / R3 / R5)

- **`nodegoat`** : candidats=54 (vérifiés=53, non vérifiés=1, CONFIRMED=13, UNCERTAIN=33, REFUTED=7) | lots LLM en échec=1/27 (3.7%)

### Comptes par règle (top 10 code/CI/CD — R11)

- **`nodegoat`** : `rules.community.json.npm.security.package-dependencies-check`=31, `logic.other`=16, `logic.xss`=11, `rules.custom.sec-audit.cicd.gha-unpinned-action`=6, `rules.community.html.security.plaintext-http-link`=5, `rules.community.javascript.lang.security.audit.code-string-concat`=3, `logic.nosqli`=3, `logic.missing_authz`=3, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=2, `logic.idor`=2

---

## Run 2026-12-23 18:20 UTC — commit `98b0644` (`full`)

_Prop 1 + budget 45m live (agy, repeat=2) — OWASP crAPI_

| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Rappel si tout vérifié | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `crapi` | **4/8** (50.0%) | 5/8 (62.5%) | 5/8 (62.5%) | 3.2% (8/252) | 0.9069 | 606 | 2431.5s | 292 136 tok | `command_injection` 2/2, `idor` 1/4, `nosqli` 0/1, `ssrf` 1/1 |
| **TOTAL** | **4/8** (50.0%) | 5/8 (62.5%) | 5/8 (62.5%) | **3.2%** (8/252) | — | 606 | 2431.5s | — | — |

### Failles manquées (baseline)

- **`crapi`** (3 manquées) : `cr-03` (idor, `services/workshop/crapi/shop/views.py`), `cr-05` (idor, `services/workshop/crapi/merchant/views.py`), `cr-08` (nosqli, `services/community/api/controllers/coupon_controller.go`)

### Santé LLM, Durées par phase & Budget (R1 / R3 / R4 / R5)

- **`crapi`** : durées [Phase1=14.0s, D4=866.5s, Phase2=464.0s, D5=1080.9s (budget=45m)] | D4 candidats=91 (vérifiés=83, non vérifiés=8 [batch_failed=8], C/U/R=30/4/49) | D5 endpoints=46/66 (non traités=20 [batch_failed=20], D5 C/U/R=86/0/0) | lots LLM en échec=10/88 (11.4%)

### Comptes par règle (top 10 code/CI/CD — R11)

- **`crapi`** : `rules.custom.sec-audit.cicd.gha-unpinned-action`=54, `rules.community.generic.nginx.security.request-host-used`=36, `logic.missing_authz`=29, `logic.other`=23, `logic.idor`=15, `rules.custom.sec-audit.supply-chain.dockerfile-unpinned-base-image`=13, `rules.custom.sec-audit.python.tls-verify-disabled`=10, `rules.community.yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext`=10, `rules.community.yaml.kubernetes.security.writable-filesystem-container`=10, `rules.community.yaml.kubernetes.security.run-as-non-root`=9
