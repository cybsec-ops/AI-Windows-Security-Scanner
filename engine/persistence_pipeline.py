from detection_engine.registry_ml import predict_registry_anomaly
from response_engine.quarantine import quarantine_file

def analyze_persistence(entry):

    value = entry.get("value","")

    risk = predict_registry_anomaly(value)

    if risk == 1:

        quarantine_file(value)

        return "malicious"

    return "benign"