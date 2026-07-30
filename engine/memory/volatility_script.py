import os

MEMORY_IMAGE = "memory.raw"

PLUGINS = [

"windows.pslist",
"windows.malfind",
"windows.netscan",
"windows.dlllist"

]

def run():

    for plugin in PLUGINS:

        cmd = f"volatility -f {MEMORY_IMAGE} {plugin}"

        os.system(cmd)

if __name__ == "__main__":

    run()