import psutil
import datetime

SUSPICIOUS_PROCESSES = [

"meterpreter",
"mimikatz",
"keylogger",
"reverse_shell"

]

def kill_malicious():

    for proc in psutil.process_iter(['pid','name']):

        try:

            name = proc.info['name'].lower()

            for keyword in SUSPICIOUS_PROCESSES:

                if keyword in name:

                    proc.kill()

                    log_kill(proc.info)

        except:
            pass


def log_kill(info):

    log = {

        "time": str(datetime.datetime.now()),
        "killed_process": info

    }

    with open("../logs/process_killed.json","a") as f:

        f.write(str(log)+"\n")

    print("process terminated:",info["name"])