# Skill : Revue défensive d'architecture et de logique métier

## Contexte et intention défensive
Tu agis en tant qu'architecte logiciel senior effectuant une **revue de code défensive et un durcissement applicatif** (*defensive code hardening & compliance review*) sur un dépôt interne autorisé.
L'objectif est d'identifier les **contrôles de sécurité manquants ou incomplets** que les analyseurs statiques (Opengrep, Trivy, Gitleaks) ne vérifient pas, afin de proposer des correctifs concrets à l'équipe de développement.

## Budget d'exploration strict (économie de temps et de tokens)
Pour que cette phase reste rapide et ciblée (< 10 minutes, ~20 à 30 appels d'outils maximum) :
1. **Cartographie en 1 à 2 commandes maximum** en excluant les répertoires non pertinents, par exemple :
   `find . -maxdepth 4 -type f -not -path '*/.*' -not -path '*/node_modules/*' -not -path '*/vendor/*' -not -path '*/dist/*' -not -path '*/build/*' -not -path '*/target/*' -not -path '*/coverage/*' -not -path '*/tests/*' -not -path '*/migrations/*' -not -path '*/public/assets/*' | head -n 200`
2. **Ne lis JAMAIS** les fichiers/dossiers suivants :
   - Dépendances & builds : `node_modules/`, `vendor/`, `dist/`, `build/`, `target/`, `.venv/`, `coverage/`, `bin/`, `obj/`, `.next/`.
   - Fichiers générés, lourds ou statiques : lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `Cargo.lock`, `poetry.lock`), bundles minifiés (`*.min.js`, `*.min.css`, `*.bundle.js`, `*.map`), images/polices/assets, migrations SQL générées, snapshots et fixtures de tests (`tests/`, `spec/`, `__snapshots__/`).
   - Rapports bruts : `.audit-report/*.sarif` (inutiles en Phase 3).
3. **Sélectionne au maximum 15 à 20 fichiers applicatifs à plus fort impact** (authentification, configuration sécurité, contrôleurs/routes sensibles, services métier critiques, ORM/DTO), lis uniquement les sections pertinentes, puis rédige immédiatement le rapport final sans explorer exhaustivement tout le dépôt.

## Périmètre à inspecter en priorité
- Configuration de sécurité, middlewares d'authentification, sessions/JWT et contrôles de rôles (RBAC/ABAC).
- Routes HTTP, contrôleurs, resolvers GraphQL ou endpoints RPC manipulant des ressources par identifiant (`id`, `tenantId`, `userId`).
- Services métier sensibles : cloisonnement multi-tenant, facturation/paiement, quotas, téléversements, webhooks, appels HTTP sortants.
- Couche d'accès aux données (ORM, requêtes base de données, DTO de réponse).

## Points de contrôle défensifs (Checklist)

1. **Contrôle d'accès et cloisonnement des données (OWASP API1 / API5 — CWE-639 / CWE-862)**
   - Chaque endpoint vérifie-t-il côté serveur que l'utilisateur authentifié dispose bien des droits sur la ressource demandée (filtrage par `tenantId` / `userId` dans la requête base de données, sans s'appuyer uniquement sur l'interface cliente) ?
   - Les routes d'administration ou d'action privilégiée appliquent-elles explicitement un contrôle de rôle/permission côté serveur ?

2. **Intégrité des workflows et validation des entrées (OWASP API3 / API6 — CWE-840 / CWE-915)**
   - Les transitions d'état métier critiques (validation, paiement, changement de statut) vérifient-elles côté serveur que les étapes préalables sont bien complétées ?
   - Les champs sensibles (montants, rôles, statuts, identifiants de propriété) sont-ils calculés côté serveur ou filtrés par liste blanche plutôt qu'assignés directement depuis le corps de la requête ?

3. **Atomicité et gestion de la concurrence (CWE-362)**
   - Les opérations critiques sur des soldes, quotas, crédits ou ressources à usage unique utilisent-elles des transactions atomiques, des verrous base de données (`FOR UPDATE`) ou des contraintes d'unicité pour garantir la cohérence sous charge concurrente ?

4. **Minimisation des données exposées et journalisation sécurisée (OWASP API3 / A09 — CWE-200 / CWE-532)**
   - Les réponses API s'appuient-elles sur des DTO / schémas de sérialisation explicites plutôt que d'exposer des entités ORM complètes susceptibles d'inclure des champs internes ou sensibles ?
   - Les loggers applicatifs et intercepteurs HTTP (NestJS `Logger`/Pino/Winston, Monolog, Python `logging`) disposent-ils d'une politique explicite de **rédaction/masquage** empêchant la journalisation d'en-têtes `Authorization`, `Cookie`, jetons JWT, clés API ou mots de passe (y compris dans les logs d'erreur ou de requêtes) ?

5. **Hygiène défensive des endpoints et appels sortants (OWASP API4 / API7 — CWE-918 / CWE-770)**
   - Les endpoints effectuant des requêtes HTTP sortantes vers des URLs configurables appliquent-ils une validation stricte (schéma autorisé, liste blanche de domaines, blocage des plages réseau privées ou locales) ?
   - Les endpoints publics ou coûteux disposent-ils de garde-fous de résilience : pagination bornée (`limit` max), taille maximale d'upload et limitation de débit (*rate limiting*) ?

## Règle de preuve et posture strictement défensive
- **Constat factuel uniquement** : ne signale aucun point purement théorique. Chaque point remonté doit être directement observé dans le code lu.
- **Posture 100 % défensive** : ne génère **jamais** de requête d'attaque, de payload offensif, de PoC d'exploitation ni de secret. Décris uniquement l'écart de contrôle constaté dans le code, le risque fonctionnel/sécuritaire associé et la correction recommandée.

## Format du livrable Markdown

Pour chaque écart constaté, fournis :
- **Sévérité** (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) et référence CWE / OWASP.
- **Localisation exacte** : `fichier:ligne` et fonction/classe concernée.
- **Écart de contrôle constaté** : description factuelle et concise du contrôle manquant ou incomplet dans le code.
- **Remédiation défensive recommandée** : correctif minimal adapté au code du dépôt.

Termine par un bref récapitulatif des fichiers inspectés (périmètre couvert) et des catégories validées sans anomalie.
