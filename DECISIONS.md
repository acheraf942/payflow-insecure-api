# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** *(Your Name(s))*  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** *(list cleaned files/commits in `.env` and `app/config.py`)*
* **TruffleHog active verification proof (temporary live secret + revocation):** *(document the temporary zero-privilege secret tested, verified detection, immediate revocation, return to `0 verified`, and why revocation always takes priority over history rewriting)*
* **`.gitleaks.toml` allowlist rationale:** *(justify scoping the allowlist strictly to the test fixture in `tests/test_api.py`)*

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** *(e.g. `GET /invoices/{invoice_id}/etag` — exact rule ID)*
* **Source → Sink Analysis & Business Rationale:** *(explain why MD5 is non-cryptographic here, why the ETag contract must be preserved, and how `# nosemgrep` was documented)*

---

## 3. SCA — Dépendances directes, transitives et atteignabilité

FastAPI 0.109.0 est une dépendance directe qui installe Starlette 0.35.1, une dépendance transitive touchée par la CVE-2024-47874 (déni de service). Après analyse du code, la fonction vulnérable de traitement des formulaires ne semble pas utilisée. Nous avons mis à jour FastAPI vers la version 0.168.0 et fixé Starlette à la version 1.10.0. Le scan incluant les dépendances transitives est passé de 35 à 0 vulnérabilité détectée. Les 6 tests sont réussis. Aucune exception Trivy nécessaire.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Priorisation automatisée des vulnérabilités

Le moteur classe 12 alertes Mock et 28 alertes Trivy selon le contexte, la sévérité et l'exploitabilité. Le Mock contient 2 P0, 2 P1, 2 P2, 3 P3 et 3 P4. Trivy contient 12 P2 et 16 P3. Le rapport brut ne permet pas de confirmer l'exposition des actifs, leur atteignabilité ou leur présence dans CISA KEV. Le contexte est donc fixé à 3 et l'exploitabilité à 1 par défaut. Dans le Mock, une CVE critique non atteignable obtient un score nul (P4), tandis qu'une CVE critique exploitée sur un actif exposé peut atteindre 27 (P0). Le CVSS seul ne suffit donc pas pour déterminer l'urgence de correction.
