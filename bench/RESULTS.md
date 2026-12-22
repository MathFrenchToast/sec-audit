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

## Run 2026-12-21 21:23 UTC — commit `94c8e18` (`full`, `--llm agy`, cible `nodegoat`)

_Essai réel J5+J6 (Phase 1 + D4 + Triage + D5 guidé + rapport D7) sur NodeGoat : 20/20 endpoints revus (0 échec D5), 33/57 candidats vérifiés D4 (16 CONFIRMED, 17 REFUTED, 3 lots échoués), 6/6 failles vérité terrain détectées (dont IDOR, Missing Authz, NoSQLi, SSRF, XSS multi-fichiers et RCE eval)._

| Cible | Rappel | Précision (code) | Findings affichés | Durée totale | Coût LLM | Détail par classe (rappel) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `nodegoat` | **6/6** (100.0%) | 25.0% (12/48) | 136 | 827s (~13m47s) | agy (D4 235s + D5 283s) | `code_injection` 1/1, `idor` 1/1, `missing_authz` 1/1, `nosqli` 1/1, `ssrf` 1/1, `xss` 1/1 |

### Failles manquées (`nodegoat` full)

- **`nodegoat`** : **aucune faille manquée (6/6 — +83,3 pts de rappel vs baseline Phase 1 `1/6`)**. Note : les autres constats confirmés sur NodeGoat correspondent à de vraies vulnérabilités additionnelles hors sous-ensemble des 6 challenges vérité terrain (Open Redirect `/learn`, ReDoS `profile.js:61`, NoSQLi `/login` & `/signup`, CSRF global, mots de passe en clair `user-dao.js`, XSS stocké `memos`/`benefits`/`signup`/`layout`).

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
