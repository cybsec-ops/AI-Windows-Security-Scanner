import subprocess
import psutil
import time
import json
import datetime

def analyze_sample(file):

    process = subprocess.Popen(file)

    time.sleep(5)

    behaviors = []

    for proc in psutil.process_iter(['pid','name','cpu_percent']):

        if proc.pid == process.pid:

            behaviors.append({

                "process":proc.info["name"],
                "cpu":proc.info["cpu_percent"]

            })

    log = {

        "time":str(datetime.datetime.now()),
        "file":file,
        "behavior":behaviors

    }

    with open("logs/sandbox_log.json","a") as f:

        f.write(json.dumps(log)+"\n")

    return behaviors