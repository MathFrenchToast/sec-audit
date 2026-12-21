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
