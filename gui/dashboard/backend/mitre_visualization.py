import json

MITRE_MAP = {

"T1059":"Execution",
"T1547":"Persistence",
"T1003":"Credential Access",
"T1486":"Impact"

}

def build_heatmap(alerts):

    heatmap = {}

    for alert in alerts:

        t = alert.get("technique")

        if t in MITRE_MAP:

            tactic = MITRE_MAP[t]

            heatmap[tactic] = heatmap.get(tactic,0)+1

    return heatmap