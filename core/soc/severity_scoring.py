MITRE_WEIGHTS = {

"T1486": 10,
"T1003": 9,
"T1547": 8,
"T1059": 6,
"T1082": 4

}

def calculate_score(alert):

    technique = alert.get("technique")

    base_score = MITRE_WEIGHTS.get(technique,3)

    risk_score = base_score * 10

    return {

        "risk_score": risk_score,
        "severity":

            "critical" if risk_score > 80
            else "high" if risk_score > 60
            else "medium" if risk_score > 40
            else "low"

    }