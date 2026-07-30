import json
import datetime

SEVERITY_LEVELS = {

"low":1,
"medium":2,
"high":3,
"critical":4

}


def create_alert(event, severity, mitre):

    alert = {

        "time": str(datetime.datetime.now()),
        "event": event,
        "severity": severity,
        "score": SEVERITY_LEVELS.get(severity,1),
        "mitre_technique": mitre

    }

    print("ALERT:",alert)

    with open("../logs/alerts.json","a") as f:

        f.write(json.dumps(alert)+"\n")

    return alert