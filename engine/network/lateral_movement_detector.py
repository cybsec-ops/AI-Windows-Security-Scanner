from core.soc.port_risk_scoring import evaluate_port

def detect_lateral_movement(scan_results):

    alerts = []

    for item in scan_results:

        port_info = evaluate_port(item["port"])

        if port_info["risk"] >= 8:

            alerts.append({

                "host":item["host"],
                "port":item["port"],
                "technique":port_info["mitre"],
                "severity":"high",
                "type":"lateral_movement"

            })

    return alerts