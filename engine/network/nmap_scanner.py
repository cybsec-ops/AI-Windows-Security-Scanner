import nmap

scanner = nmap.PortScanner()


def automated_scan():

    target_range = "192.168.31.0/24"

    scanner.scan(

        hosts=target_range,
        arguments="-T4 -F"

    )


    results = []


    for host in scanner.all_hosts():

        for proto in scanner[host].all_protocols():

            ports = scanner[host][proto].keys()

            for port in ports:

                results.append({

                    "host":host,
                    "port":port,
                    "protocol":proto

                })

    return results