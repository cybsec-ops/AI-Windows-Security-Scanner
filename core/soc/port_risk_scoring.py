HIGH_RISK_PORTS = {

445: {"service":"SMB","risk":9,"mitre":"T1021"},
3389: {"service":"RDP","risk":9,"mitre":"T1021"},
22: {"service":"SSH","risk":7,"mitre":"T1021"},
21: {"service":"FTP","risk":7,"mitre":"T1048"},
23: {"service":"Telnet","risk":9,"mitre":"T1021"},
135: {"service":"RPC","risk":8,"mitre":"T1047"},
139: {"service":"NetBIOS","risk":8,"mitre":"T1021"},
4444: {"service":"Metasploit","risk":10,"mitre":"T1105"},
8080: {"service":"Proxy","risk":6,"mitre":"T1071"},
53: {"service":"DNS","risk":6,"mitre":"T1071"}

}


def evaluate_port(port):

    if port in HIGH_RISK_PORTS:

        return HIGH_RISK_PORTS[port]

    return {

        "service":"unknown",
        "risk":3,
        "mitre":"T1046"

    }