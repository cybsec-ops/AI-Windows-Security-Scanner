import os

from engine.yara_scan import scan_file
from engine.anomaly_detector import detect as ml_detect


def analyze_file(file_path):

    result = {

        "file": file_path,
        "yara": None,
        "ml": None,
        "risk_score": 0,
        "verdict": "unknown"

    }


    ##################################################
    # YARA detection
    ##################################################

    yara_hits = scan_file(file_path)

    if yara_hits:

        result["yara"] = yara_hits

        result["risk_score"] += 50


    ##################################################
    # ML detection
    ##################################################

    ml_result = ml_detect(file_path)

    result["ml"] = ml_result


    if ml_result == "high_risk":

        result["risk_score"] += 40

    elif ml_result == "medium_risk":

        result["risk_score"] += 25

    elif ml_result == "low_risk":

        result["risk_score"] += 10


    ##################################################
    # verdict
    ##################################################

    if result["risk_score"] >= 70:

        result["verdict"] = "malware"

    elif result["risk_score"] >= 40:

        result["verdict"] = "suspicious"

    else:

        result["verdict"] = "benign"


    return result