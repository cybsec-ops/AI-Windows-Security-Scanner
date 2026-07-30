MITRE_WEIGHTS = {

"T1059":70,
"T1003":90,
"T1055":85,
"T1486":100,
"T1071":65,
"T1547":75

}

def calculate_score(techniques):

    score = 0

    for t in techniques:

        score += MITRE_WEIGHTS.get(t,50)

    return min(score,100)