from scapy.all import sniff, IP, TCP, UDP, conf
import json
import datetime
import os

LOG_FILE = "logs/network_log.json"

SUSPICIOUS_PORTS = [4444, 1337, 6666, 5555, 9001]

def detect_packet(packet):

    if packet.haslayer(IP):

        src = packet[IP].src
        dst = packet[IP].dst

        proto = "OTHER"

        if packet.haslayer(TCP):

            proto = "TCP"
            dport = packet[TCP].dport

        elif packet.haslayer(UDP):

            proto = "UDP"
            dport = packet[UDP].dport

        else:

            dport = 0


        event = {

            "time": str(datetime.datetime.now()),
            "src_ip": src,
            "dst_ip": dst,
            "protocol": proto,
            "port": dport

        }


        if dport in SUSPICIOUS_PORTS:

            print("NETWORK ALERT:", event)

            os.makedirs("logs", exist_ok=True)

            with open(LOG_FILE,"a") as f:

                f.write(json.dumps(event)+"\n")



def start_capture():

    try:

        conf.use_pcap = True

        sniff(

            prn=detect_packet,
            store=False

        )

    except Exception as e:

        print("Falling back to Layer 3 capture:", e)

        sniff(

            prn=detect_packet,
            store=False,
            L3socket=conf.L3socket

        )