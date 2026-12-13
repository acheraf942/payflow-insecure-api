# Rapport de priorisation des vulnérabilités P0 à P4

Score = Contexte × Sévérité × Exploitabilité

## 1. Comparaison des résultats

| Priorité | Mock | Trivy | SLA |
|---|---:|---:|---|
| P0 | 2 | 0 | Moins de 24 h |
| P1 | 2 | 0 | 7 jours |
| P2 | 2 | 12 | 30 jours |
| P3 | 3 | 16 | 90 jours |
| P4 | 3 | 0 | Clôturé |
| Total | 12 | 28 | - |

## 2. Classement des alertes Mock

| CVE | Package | Version | Actif | CVSS | Sévérité | Contexte | Exploitabilité | Score | Priorité | SLA | Action |
|---|---|---|---|---:|---|---:|---:|---:|---|---|---|
| CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | 9.1 | CRITICAL | 3 | 3 | 27 | P0 | Moins de 24 h | Correction immédiate |
| CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | 8.7 | HIGH | 3 | 3 | 18 | P0 | Moins de 24 h | Correction immédiate |
| CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | 9.0 | CRITICAL | 2 | 2 | 12 | P1 | 7 jours | Correction prioritaire |
| CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | 7.5 | HIGH | 3 | 2 | 12 | P1 | 7 jours | Correction prioritaire |
| CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | 7.1 | HIGH | 2 | 2 | 8 | P2 | 30 jours | Planifier la correction |
| CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | 7.4 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | 7.2 | HIGH | 1 | 2 | 4 | P3 | 90 jours | Correction non urgente |
| CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | 5.3 | MEDIUM | 2 | 2 | 4 | P3 | 90 jours | Correction non urgente |
| CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | 7.5 | HIGH | 1 | 1 | 2 | P3 | 90 jours | Correction non urgente |
| CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | 3.7 | LOW | 1 | 1 | 1 | P4 | Clôturé | Clôture selon le barème, justification à conserver |
| CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | 10.0 | CRITICAL | 3 | 0 | 0 | P4 | Clôturé | Clôture selon le barème, justification à conserver |
| CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | 9.8 | CRITICAL | 2 | 0 | 0 | P4 | Clôturé | Clôture selon le barème, justification à conserver |

## 3. Classement des alertes Trivy

| CVE | Package | Version | Actif | CVSS | Sévérité | Contexte | Exploitabilité | Score | Priorité | SLA | Action |
|---|---|---|---|---:|---|---:|---:|---:|---|---|---|
| CVE-2026-24486 | python-multipart | 0.0.6 | payflow-insecure-api | 8.6 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-97687 | urllib3 | 1.26.16 | payflow-insecure-api | 8.1 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2024-24762 | python-multipart | 0.0.6 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2024-53981 | python-multipart | 0.0.6 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-42561 | python-multipart | 0.0.6 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-53539 | python-multipart | 0.0.6 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2025-66418 | urllib3 | 1.26.16 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2025-66471 | urllib3 | 1.26.16 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-21441 | urllib3 | 1.26.16 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-97689 | urllib3 | 1.26.16 | payflow-insecure-api | 7.5 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2023-43804 | urllib3 | 1.26.16 | payflow-insecure-api | 5.9 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2026-44431 | urllib3 | 1.26.16 | payflow-insecure-api | 5.3 | HIGH | 3 | 1 | 6 | P2 | 30 jours | Planifier la correction |
| CVE-2024-56201 | jinja2 | 3.1.2 | payflow-insecure-api | 8.8 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2025-27516 | jinja2 | 3.1.2 | payflow-insecure-api | 8.8 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-56326 | jinja2 | 3.1.2 | payflow-insecure-api | 7.8 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2025-71176 | pytest | 8.0.0 | payflow-insecure-api | 6.8 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | 5.6 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-22195 | jinja2 | 3.1.2 | payflow-insecure-api | 5.4 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | 5.4 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2026-40347 | python-multipart | 0.0.6 | payflow-insecure-api | 5.3 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-47081 | requests | 2.31.0 | payflow-insecure-api | 5.3 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2025-50181 | urllib3 | 1.26.16 | payflow-insecure-api | 5.3 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2026-25645 | requests | 2.31.0 | payflow-insecure-api | 4.4 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2024-37891 | urllib3 | 1.26.16 | payflow-insecure-api | 4.4 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2023-45803 | urllib3 | 1.26.16 | payflow-insecure-api | 4.2 | MEDIUM | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2026-53537 | python-multipart | 0.0.6 | payflow-insecure-api | 3.7 | LOW | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2026-53538 | python-multipart | 0.0.6 | payflow-insecure-api | 3.7 | LOW | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |
| CVE-2026-53540 | python-multipart | 0.0.6 | payflow-insecure-api | 3.7 | LOW | 3 | 1 | 3 | P3 | 90 jours | Correction non urgente |

## 4. Limites du rapport Trivy brut

| Information | Mock enrichi | Trivy brut |
|---|---|---|
| CVE et dépendance | Disponible | Disponible |
| Sévérité et CVSS | Disponible | Disponible si renseigné |
| Contexte de l'actif | Renseigné | Non renseigné |
| Exploitation active (CISA KEV) | Renseignée | Non vérifiée |
| Preuve d'exploitation publique | Renseignée | Non vérifiée |
| Atteignabilité dans le code | Renseignée | Non vérifiée |

Pour Trivy, le contexte est fixé à 3 et l'exploitabilité à 1 par défaut.
Ces valeurs sont des hypothèses et non des informations vérifiées.
Une sévérité inconnue reçoit un score de 3 par précaution.

## 5. Analyse comparative

Dans le jeu Mock, CVE-2024-24762 obtient un score de 27 (P0), contre 6 (P2) dans Trivy.
Cette différence vient de la sévérité et des informations d'exploitation du scénario Mock.

Les CVE-2024-3094 et CVE-2023-35116 sont classées P4 dans le Mock malgré leurs CVSS de 10 et 9.8.
Leur exploitabilité est considérée comme nulle dans le scénario fourni.

L'absence de P0 et P1 dans le classement Trivy ne prouve pas l'absence de risques urgents.
Une analyse complémentaire du contexte, de CISA KEV et de l'atteignabilité est nécessaire.

Les données Mock sont fictives et les statuts d'exploitation ne sont pas vérifiés en conditions réelles.
Le classement Trivy porte sur le rapport initial du C3, avant la correction des dépendances.

## 6. Conclusion

Le CVSS mesure la gravité technique d'une vulnérabilité.
La priorisation permet de déterminer l'urgence de traitement selon le contexte et l'exploitabilité.
Une clôture P4 doit être justifiée et réévaluée si le contexte évolue.
