SUSPICIOUS_PORT_PATTERNS = {

4444:"Metasploit listener",
1337:"backdoor",
6666:"IRC botnet",
5555:"Android debug bridge abuse",
9001:"TOR traffic"

}


def check_suspicious_ports(scan_results):

    findings = []

    for entry in scan_results:

        port = entry["port"]

        if port in SUSPICIOUS_PORT_PATTERNS:

            findings.append({

                "host":entry["host"],
                "port":port,
                "reason":SUSPICIOUS_PORT_PATTERNS[port],
                "mitre":"T1071"

            })

    return findings