# Comptage de référence des routes — OWASP Juice Shop (`D2`)

* **Cible** : `juice-shop/juice-shop` @ `2ce4a9b3f6eabb27affe2cdb80cee71958142ac2`
* **Fichier principal** : `server.ts`
* **Méthode de comptage manuel** : relevé de toutes les déclarations actives (non commentées) `app.<get|post|put|patch|delete|all>(path|paths[], ...)` dans `server.ts` (expansion des tableaux de chemins comme `['/.well-known/security.txt', '/security.txt']`).

## Résultats mesurés (`sec-audit:local`, jalon J3 / D2)

| Indicateur | Valeur mesurée | Objectif D2 |
| :--- | :---: | :---: |
| Routes HTTP directes dans `server.ts` (référence manuelle) | **111** | — |
| Routes `server.ts` extraites dans `surface.json` (incluant `app.route(...)`) | **113** | — |
| **Rappel sur les routes `server.ts`** | **111 / 111 (100,0 %)** | ≥ 90 % |
| Endpoints totaux inventoriés dans tout le dépôt | **298** | — |
| Fonctions dangereuses (`sinks`) inventoriées | **76** | — |
| Autres points d'entrée (`entrypoints_other`) | **25** | — |
| **Temps ajouté par l'étape d'inventaire `[3b/4]`** | **4 s** | < 120 s (2 min) |
| **Stack auto-détectée** | `typescript (75.3%)`, `yaml (11.4%)`, `html (9.4%)`, `javascript (1.7%)` ; framework `express` | Automatique |
