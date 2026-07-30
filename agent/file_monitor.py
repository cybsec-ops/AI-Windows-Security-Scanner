from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import datetime
import hashlib
import os
import json
import threading


LOG_FILE = "logs/file_events.json"

# only monitor executable-type artifacts
MONITORED_EXTENSIONS = {
".exe",
".dll",
".sys",
".bin",
".ps1",
".bat",
".js"
}


class FileMonitor(FileSystemEventHandler):

    def __init__(self, path):

        self.path = path

        os.makedirs("logs", exist_ok=True)

        self.seen_files = set()
        self.observer = None


    #########################################################
    # FILTER FILE TYPES
    #########################################################

    def should_monitor(self, file_path):

        ext = os.path.splitext(file_path)[1].lower()

        return ext in MONITORED_EXTENSIONS


    #########################################################
    # HASH FILE
    #########################################################

    def hash_file(self, file):

        try:

            sha256 = hashlib.sha256()

            with open(file,"rb") as f:

                for chunk in iter(lambda: f.read(4096), b""):

                    sha256.update(chunk)

            return sha256.hexdigest()

        except Exception:

            return None


    #########################################################
    # LOG EVENT
    #########################################################

    def log_event(self, event_type, file):

        if not self.should_monitor(file):

            return

        log = {

            "timestamp": str(datetime.datetime.now()),
            "event": event_type,
            "file_path": file,
            "sha256": self.hash_file(file),
            "source": "file_monitor"

        }

        print("FILE EVENT:", log)

        with open(LOG_FILE,"a") as f:

            f.write(json.dumps(log) + "\n")


    #########################################################
    # WATCHDOG EVENTS
    #########################################################

    def on_created(self, event):

        if not event.is_directory:

            if self.should_monitor(event.src_path):

                self.log_event("created", event.src_path)

                self.seen_files.add(event.src_path)


    def on_modified(self, event):

        if not event.is_directory:

            if self.should_monitor(event.src_path):

                self.log_event("modified", event.src_path)

                self.seen_files.add(event.src_path)


    #########################################################
    # INITIAL DIRECTORY SCAN
    #########################################################

    def scan_directory(self):

        detected_files = []

        for root, dirs, files in os.walk(self.path):

            for file in files:

                full_path = os.path.join(root, file)

                if not self.should_monitor(full_path):

                    continue

                if full_path not in self.seen_files:

                    detected_files.append(full_path)

                    self.seen_files.add(full_path)

                    self.log_event("discovered", full_path)

        return detected_files


    #########################################################
    # START REAL-TIME MONITOR
    #########################################################

    def start(self, stop_event=None):

        observer = Observer()
        self.observer = observer

        observer.schedule(self, self.path, recursive=True)

        observer.start()

        print("Real-time file monitoring started on:", self.path)

        if stop_event is None:
            observer.join()
        else:
            stop_event.wait()
            self.stop()

    def stop(self):
        if self.observer and self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=3)
