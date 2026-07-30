import win32serviceutil
import win32service
import win32event
import servicemanager
import subprocess
import os
import time
import sys


############################################################
# CONFIGURATION
############################################################

SERVICE_NAME = "EDRAgent"
DISPLAY_NAME = "EDR Antivirus Agent"
DESCRIPTION = "AI-powered Endpoint Detection and Response Service"


# path to compiled exe
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

EDR_EXE = os.path.join(
    os.path.dirname(BASE_DIR),
    "dist",
    "EDR_Agent.exe"
)

LOG_FILE = os.path.join(
    os.path.dirname(BASE_DIR),
    "logs",
    "service.log"
)


############################################################
# LOGGING
############################################################

def log(message):

    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

    with open(LOG_FILE, "a") as f:

        f.write(f"{time.ctime()} : {message}\n")


############################################################
# SERVICE CLASS
############################################################

class EDRService(win32serviceutil.ServiceFramework):

    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = DISPLAY_NAME
    _svc_description_ = DESCRIPTION


    def __init__(self, args):

        win32serviceutil.ServiceFramework.__init__(self, args)

        self.stop_event = win32event.CreateEvent(None, 0, 0, None)

        self.process = None


    ########################################################
    # STOP SERVICE
    ########################################################

    def SvcStop(self):

        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)

        log("Service stopping...")

        if self.process:

            try:

                self.process.terminate()

            except Exception as e:

                log(f"Error terminating process: {e}")

        win32event.SetEvent(self.stop_event)


    ########################################################
    # START SERVICE
    ########################################################

    def SvcDoRun(self):

        servicemanager.LogInfoMsg("EDR Service starting")

        log("Service started")

        self.main()


    ########################################################
    # SERVICE LOOP
    ########################################################

    def main(self):

        while True:

            try:

                if not os.path.exists(EDR_EXE):

                    log("EDR executable not found")

                    time.sleep(10)

                    continue


                log("Starting EDR agent")

                self.process = subprocess.Popen(

                    [EDR_EXE],

                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,

                    creationflags=subprocess.CREATE_NO_WINDOW

                )


                # wait until process stops
                self.process.wait()

                log("EDR process stopped unexpectedly, restarting...")

                time.sleep(5)


            except Exception as e:

                log(f"Service error: {e}")

                time.sleep(10)


############################################################
# INSTALL / REMOVE SERVICE
############################################################

if __name__ == "__main__":

    win32serviceutil.HandleCommandLine(EDRService)