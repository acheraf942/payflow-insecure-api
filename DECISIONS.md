# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Acheraf Kouider, Mael Aidibe  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secrets — Gitleaks, TruffleHog et révocation
* **Purge :** le `.env` du commit `2a17b1d` (AWS, Stripe, Anthropic, Postgres) restait lisible malgré le `git rm` du commit `936bd97`. Il a été supprimé de tout l'historique avec `git filter-repo --invert-paths --path .env`. Les secrets de `app/config.py` (commit `5ec73e6`) ont été remplacés par `***REMOVED***` avec `--replace-text`, et le code les lit maintenant avec `os.getenv`. Après le `push --force`, Gitleaks et TruffleHog trouvent 0 secret.
* **Preuve TruffleHog :** nous avons utilisé un GitHub PAT *fine-grained* sans aucune permission, testé en local dans un dépôt jetable (la Push Protection de GitHub bloque ce type de token au push). À 19:07:03, il est détecté en `Verified: True`. Après sa suppression sur GitHub, le même scan à 19:08:25 donne `0 verified`. La **révocation passe avant la purge** : un secret poussé a pu être copié, et réécrire l'historique ne le rend pas invalide.
* **Allowlist `.gitleaks.toml` :** l'exception porte uniquement sur la **valeur exacte** de la clé factice de `tests/test_api.py`, pas sur le fichier entier. Une allowlist par `paths` masquerait un vrai secret ajouté plus tard dans les tests : nous l'avons vérifié avec une deuxième clé, qui n'était plus détectée.

---

## 2. SAST — Faux positif dans `app/main.py`
* **Endpoint et règle :** `GET /invoices/{invoice_id}/etag`, règle `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.
* **Analyse :** la source est `invoice_id`, mais la requête SQL est déjà paramétrée. MD5 ne reçoit que `id:montant:devise`, des données non secrètes, pour produire un **ETag de cache HTTP**. Il ne sert ni pour un mot de passe, ni pour une signature, ni pour un contrôle d'intégrité : une collision ne provoquerait au pire qu'une erreur de cache. Le test de contrat `test_invoice_cache_etag_format` impose un MD5 hexadécimal de 32 caractères attendu par le CDN. Nous avons essayé SHA-256 : le test échoue. Le code reste donc inchangé.
* **Traitement :** un `# nosemgrep:` vise **uniquement cette règle, sur cette ligne**, avec un commentaire de justification au-dessus. Dans GitHub, l'alerte #14 a été fermée en *False positive* avec la même justification.
* **Vraies failles corrigées :** l'injection SQL (requête paramétrée `?`), l'injection de commande (liste d'arguments, sans `shell=True`) et `yaml.load` (remplacé par `yaml.safe_load`). Semgrep trouve 0 résultat, pytest passe 6/6.

---

## 3. SCA — Dépendances directes, transitives et atteignabilité

FastAPI 0.109.0 est une dépendance directe qui installe Starlette 0.35.1, une dépendance transitive touchée par la CVE-2024-47874 (déni de service). Après analyse du code, la fonction vulnérable de traitement des formulaires ne semble pas utilisée. Nous avons mis à jour FastAPI vers la version 0.168.0 et fixé Starlette à la version 1.10.0. Le scan incluant les dépendances transitives est passé de 35 à 0 vulnérabilité détectée. Les 6 tests sont réussis. Aucune exception Trivy nécessaire.

---

## 4. Conteneur — Avant / Après
| Mesure | `Dockerfile` initial (`python:3.12`) | `Dockerfile` durci (multi-stage, `distroless/python3-debian13:nonroot`) |
| :--- | :---: | :---: |
| **Taille de l'image (Mo)** | 1317 | **107** |
| **Utilisateur (`UID`)** | `root (0)` | **`nonroot (65532)`** |
| **Shell / `curl` / `nc` présents** | Oui (+ `bash`, `wget`, `vim`, `apt`) | **Non** |
| **CVE Trivy `HIGH` / `CRITICAL` corrigeables** | 166 / 1 | **0 / 0** |

L'étape *builder* installe les dépendances avec `pip`, et l'image finale ne reçoit que `app/` et les paquets installés. Il n'y a pas de shell : `docker run --entrypoint sh` échoue (`executable file not found`). Le `.dockerignore` exclut `.git/`, `.env`, `infra/`, `tests/` et `triage/`. Notre premier essai avec `python3-debian12` laissait 24 CVE HIGH corrigeables, d'où le passage à Debian 13. Il reste 18 HIGH sans correctif publié, ignorées par `ignore-unfixed`, à surveiller.

---

## 5. Priorisation automatisée des vulnérabilités

Le moteur classe 12 alertes Mock et 28 alertes Trivy selon le contexte, la sévérité et l'exploitabilité. Le Mock contient 2 P0, 2 P1, 2 P2, 3 P3 et 3 P4. Trivy contient 12 P2 et 16 P3. Le rapport brut ne permet pas de confirmer l'exposition des actifs, leur atteignabilité ou leur présence dans CISA KEV. Le contexte est donc fixé à 3 et l'exploitabilité à 1 par défaut. Dans le Mock, une CVE critique non atteignable obtient un score nul (P4), tandis qu'une CVE critique exploitée sur un actif exposé peut atteindre 27 (P0). Le CVSS seul ne suffit donc pas pour déterminer l'urgence de correction.
