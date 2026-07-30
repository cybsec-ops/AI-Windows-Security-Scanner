def correlate(events):

    techniques = [e["technique"] for e in events]

    alerts = []

    if "T1055" in techniques and "T1003" in techniques:

        alerts.append("APT style attack detected")

    if "T1486" in techniques:

        alerts.append("possible ransomware attack")

    return alerts