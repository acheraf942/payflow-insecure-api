#!/usr/bin/env python3
"""
PayFlow DevSecOps - Moteur de priorisation des vulnérabilités SCA

Objectifs du chantier C6 :
1. Charger les 12 vulnérabilités du jeu de données Mock.
2. Importer le rapport initial Trivy au format JSON ou SARIF.
3. Calculer le score selon le contexte, la sévérité et l'exploitabilité.
4. Attribuer une priorité P0 à P4 et un délai de correction.
5. Générer un rapport comparatif au format Markdown.

Barème :
- P0 : score >= 18, correction sous 24 h.
- P1 : score de 12 à 17, correction sous 7 jours.
- P2 : score de 6 à 11, correction sous 30 jours.
- P3 : score de 2 à 5, correction sous 90 jours.
- P4 : score de 0 à 1, clôture selon le barème.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """Convertit le rapport Trivy au même format que les données Mock."""

    vulnerabilities = []

    # Lecture du rapport JSON
    if trivy_json_path.exists():
        with trivy_json_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        for result in data.get("Results", []):
            for vuln in result.get("Vulnerabilities") or []:

                # Récupération du score CVSS selon la source de Trivy
                cvss = vuln.get("CVSS") or {}
                source = vuln.get("SeveritySource")

                cvss_score = cvss.get(source, {}).get("V3Score")

                # Recherche du score dans les autres sources si nécessaire
                if cvss_score is None:
                    cvss_score = next(
                        (value["V3Score"] for value in cvss.values()
                         if "V3Score" in value),
                        None
                    )

                vulnerabilities.append({
                    "cve_id": vuln["VulnerabilityID"],
                    "package": vuln.get("PkgName", "UNKNOWN"),
                    "installed_version": vuln.get("InstalledVersion", "UNKNOWN"),
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "cvss_score": cvss_score,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": "Contexte et exploitabilité supposés, non fournis par Trivy."
                })

    # Lecture du rapport SARIF si le JSON est absent
    elif trivy_sarif_path.exists():
        with trivy_sarif_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        for run in data.get("runs", []):
            rules = {
                rule["id"]: rule
                for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
            }

            for result in run.get("results", []):
                rule_id = result["ruleId"]
                rule = rules.get(rule_id, {})
                properties = rule.get("properties", {})

                cvss_score = properties.get("security-severity")
                if cvss_score is not None:
                    cvss_score = float(cvss_score)

                # Conversion du score CVSS en niveau de sévérité
                if cvss_score is None:
                    severity = "UNKNOWN"
                elif cvss_score >= 9:
                    severity = "CRITICAL"
                elif cvss_score >= 7:
                    severity = "HIGH"
                elif cvss_score >= 4:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

                vulnerabilities.append({
                    "cve_id": rule_id,
                    "package": "UNKNOWN",
                    "installed_version": "UNKNOWN",
                    "asset_name": default_asset,
                    "asset_context": default_context,
                    "severity": severity,
                    "cvss_score": cvss_score,
                    "exploitability": "NO_KNOWN_EXPLOIT",
                    "notes": "Informations limitées du rapport SARIF."
                })

    else:
        raise FileNotFoundError("Aucun rapport Trivy disponible.")

    return vulnerabilities


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Calcule le score de risque et attribue une priorité."""

    # Récupération des trois scores
    ctx_score = ASSET_CONTEXT_SCORES[vuln["asset_context"]]
    sev_score = SEVERITY_SCORES.get(vuln["severity"], 3)
    exp_score = EXPLOITABILITY_SCORES[vuln["exploitability"]]

    # Calcul du score global
    total_score = ctx_score * sev_score * exp_score

    # Attribution de la priorité et du délai de correction
    if total_score >= 18:
        priority = "P0"
        sla = "Moins de 24 h"
        action = "Correction immédiate"

    elif total_score >= 12:
        priority = "P1"
        sla = "7 jours"
        action = "Correction prioritaire"

    elif total_score >= 6:
        priority = "P2"
        sla = "30 jours"
        action = "Planifier la correction"

    elif total_score >= 2:
        priority = "P3"
        sla = "90 jours"
        action = "Correction non urgente"

    else:
        priority = "P4"
        sla = "Clôturé"
        action = "Clôture selon le barème, justification à conserver"

    # Conservation des données initiales et ajout des résultats
    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": total_score,
        "priority": priority,
        "sla": sla,
        "action": action
    }


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """Génère le rapport comparatif des deux analyses."""

    lines = [
        "# Rapport de priorisation des vulnérabilités P0 à P4",
        "",
        "Score = Contexte × Sévérité × Exploitabilité",
        "",
        "## 1. Comparaison des résultats",
        "",
        "| Priorité | Mock | Trivy | SLA |",
        "|---|---:|---:|---|"
    ]

    sla_by_priority = {
        "P0": "Moins de 24 h",
        "P1": "7 jours",
        "P2": "30 jours",
        "P3": "90 jours",
        "P4": "Clôturé"
    }

    # Comptage des alertes pour chaque priorité
    for priority in ["P0", "P1", "P2", "P3", "P4"]:
        mock_count = sum(
            v["priority"] == priority for v in mock_results
        )
        trivy_count = sum(
            v["priority"] == priority for v in trivy_results
        )

        lines.append(
            f"| {priority} | {mock_count} | {trivy_count} | "
            f"{sla_by_priority[priority]} |"
        )

    lines.append(
        f"| Total | {len(mock_results)} | {len(trivy_results)} | - |"
    )

    # Création des tableaux de classement
    for title, results in [
        ("2. Classement des alertes Mock", mock_results),
        ("3. Classement des alertes Trivy", trivy_results)
    ]:
        lines.extend([
            "",
            f"## {title}",
            "",
            "| CVE | Package | Version | Actif | CVSS | Sévérité | Contexte | Exploitabilité | Score | Priorité | SLA | Action |",
            "|---|---|---|---|---:|---|---:|---:|---:|---|---|---|"
        ])

        for v in results:
            cvss = v.get("cvss_score")
            if cvss is None:
                cvss = "N/D"

            lines.append(
                f'| {v["cve_id"]} '
                f'| {v["package"]} '
                f'| {v["installed_version"]} '
                f'| {v["asset_name"]} '
                f'| {cvss} '
                f'| {v["severity"]} '
                f'| {v["ctx_score"]} '
                f'| {v["exp_score"]} '
                f'| {v["score"]} '
                f'| {v["priority"]} '
                f'| {v["sla"]} '
                f'| {v["action"]} |'
            )

    # Comparaison des informations disponibles
    lines.extend([
        "",
        "## 4. Limites du rapport Trivy brut",
        "",
        "| Information | Mock enrichi | Trivy brut |",
        "|---|---|---|",
        "| CVE et dépendance | Disponible | Disponible |",
        "| Sévérité et CVSS | Disponible | Disponible si renseigné |",
        "| Contexte de l'actif | Renseigné | Non renseigné |",
        "| Exploitation active (CISA KEV) | Renseignée | Non vérifiée |",
        "| Preuve d'exploitation publique | Renseignée | Non vérifiée |",
        "| Atteignabilité dans le code | Renseignée | Non vérifiée |",
        "",
        "Pour Trivy, le contexte est fixé à 3 et "
        "l'exploitabilité à 1 par défaut.",
        "Ces valeurs sont des hypothèses et non des informations vérifiées.",
        "Une sévérité inconnue reçoit un score de 3 par précaution.",
        "",
        "## 5. Analyse comparative",
        "",
        "Dans le jeu Mock, CVE-2024-24762 obtient un score "
        "de 27 (P0), contre 6 (P2) dans Trivy.",
        "Cette différence vient de la sévérité et des "
        "informations d'exploitation du scénario Mock.",
        "",
        "Les CVE-2024-3094 et CVE-2023-35116 sont classées "
        "P4 dans le Mock malgré leurs CVSS de 10 et 9.8.",
        "Leur exploitabilité est considérée comme nulle "
        "dans le scénario fourni.",
        "",
        "L'absence de P0 et P1 dans le classement Trivy "
        "ne prouve pas l'absence de risques urgents.",
        "Une analyse complémentaire du contexte, de "
        "CISA KEV et de l'atteignabilité est nécessaire.",
        "",
        "Les données Mock sont fictives et les statuts "
        "d'exploitation ne sont pas vérifiés en conditions réelles.",
        "Le classement Trivy porte sur le rapport initial "
        "du C3, avant la correction des dépendances.",
        "",
        "## 6. Conclusion",
        "",
        "Le CVSS mesure la gravité technique d'une vulnérabilité.",
        "La priorisation permet de déterminer l'urgence "
        "de traitement selon le contexte et l'exploitabilité.",
        "Une clôture P4 doit être justifiée et réévaluée "
        "si le contexte évolue."
    ])

    # Enregistrement du rapport Markdown
    output_path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], (r.get("cvss_score") or 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], (r.get("cvss_score") or 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnérabilités traitées.")
    print(f"[Trivy] {len(trivy_results)} vulnérabilités SCA réelles traitées.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nRapport comparatif généré avec succès : {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
