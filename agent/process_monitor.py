import psutil
import hashlib
import datetime
import json
import os
import time


LOG_FILE = "logs/process_events.json"

SUSPICIOUS_PROCESS_NAMES = {

"powershell.exe",
"cmd.exe",
"wscript.exe",
"cscript.exe",
"mshta.exe",
"rundll32.exe",
"regsvr32.exe",
"wmic.exe"

}


class ProcessMonitor:

    def __init__(self):

        self.known_processes = set()

        os.makedirs("logs", exist_ok=True)


    #########################################################
    # HASH PROCESS BINARY
    #########################################################

    def hash_process(self, path):

        try:

            sha256 = hashlib.sha256()

            with open(path,"rb") as f:

                for chunk in iter(lambda:f.read(4096),b""):

                    sha256.update(chunk)

            return sha256.hexdigest()

        except (OSError, PermissionError):

            return None


    #########################################################
    # LOG PROCESS EVENT
    #########################################################

    def log_event(self, proc):

        log = {

            "timestamp": str(datetime.datetime.now()),
            "pid": proc.pid,
            "name": proc.name(),
            "path": proc.exe() if proc.exe() else None,
            "sha256": self.hash_process(proc.exe()) if proc.exe() else None,
            "mitre": "T1059",
            "source": "process_monitor"

        }

        print("PROCESS EVENT:", log)

        with open(LOG_FILE,"a") as f:

            f.write(json.dumps(log)+"\n")


    #########################################################
    # PROCESS SCAN (used in main.py)
    #########################################################

    def scan_processes(self):

        for proc in psutil.process_iter():

            try:

                name = proc.name().lower()

                if proc.pid not in self.known_processes:

                    self.known_processes.add(proc.pid)


                    if name in SUSPICIOUS_PROCESS_NAMES:

                        self.log_event(proc)


            except (psutil.Error, OSError):

                continue

    def start(self, stop_event=None, interval=2):
        while stop_event is None or not stop_event.wait(interval):
            self.scan_processes()
