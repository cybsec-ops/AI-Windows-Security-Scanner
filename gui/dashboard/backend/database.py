import json
import os

LOG_DIR = "../../logs"

def read_log(file):

    path = os.path.join(LOG_DIR,file)

    if not os.path.exists(path):

        return []

    with open(path,"r") as f:

        return [json.loads(line) for line in f]


def get_alerts():

    return read_log("alerts.json")


def get_telemetry():

    return read_log("telemetry.json")


def get_network_logs():

    return read_log("network_log.json")


def get_quarantine():

    return read_log("quarantine_log.json")