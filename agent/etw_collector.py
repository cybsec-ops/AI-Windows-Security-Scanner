import etw
import datetime
import json

PROVIDERS = [

"Microsoft-Windows-Kernel-Process",
"Microsoft-Windows-Kernel-File",
"Microsoft-Windows-Kernel-Registry"

]


def event_callback(event):

    log = {

        "time": str(datetime.datetime.now()),
        "provider": event.provider_name,
        "event_id": event.id,
        "data": str(event)

    }

    print(log)

    with open("../logs/etw_log.json","a") as f:

        f.write(json.dumps(log)+"\n")


def start_etw():

    session = etw.ETW(

        providers=PROVIDERS,

        event_callback=event_callback

    )

    session.start()

    input("collecting ETW events...")

    session.stop()


if __name__ == "__main__":

    start_etw()