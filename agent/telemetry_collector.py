import psutil
import json
import datetime
import socket
import os
import time

from core.platform.paths import DEFAULT_LOG_DIR

class TelemetryCollector:

    def __init__(self):

        self.hostname = socket.gethostname()

    def collect_system_info(self):

        telemetry = {

            "time": str(datetime.datetime.now()),
            "hostname": self.hostname,
            "cpu_percent": psutil.cpu_percent(interval=1),
            "memory_percent": psutil.virtual_memory().percent,
            "disk_percent": psutil.disk_usage('/').percent,
            "boot_time": psutil.boot_time()

        }

        return telemetry


    def collect_network_connections(self):

        connections = []

        for conn in psutil.net_connections():

            if conn.raddr:

                connections.append({

                    "local_ip": conn.laddr.ip,
                    "remote_ip": conn.raddr.ip,
                    "remote_port": conn.raddr.port,
                    "status": conn.status

                })

        return connections


    def start(self, stop_event=None, interval=15):

        DEFAULT_LOG_DIR.mkdir(parents=True, exist_ok=True)
        while stop_event is None or not stop_event.is_set():

            data = {

                "system": self.collect_system_info(),
                "network": self.collect_network_connections()

            }

            with (DEFAULT_LOG_DIR / "telemetry.json").open("a", encoding="utf-8") as f:

                f.write(json.dumps(data) + "\n")

            if stop_event is not None:
                if stop_event.wait(interval):
                    break
            else:
                time.sleep(interval)
