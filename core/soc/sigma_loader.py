import yaml
import os
from core.platform.paths import SIGMA_DIR


def load_sigma(directory=SIGMA_DIR):

    rules = []

    for root,_,files in os.walk(directory):

        for file in files:

            if file.endswith(".yml"):

                path = os.path.join(root,file)

                try:

                    with open(path,"r",encoding="utf-8") as f:

                        rule = yaml.safe_load(f)

                        rules.append(rule)

                except Exception as e:

                    print("Sigma load error:", path, e)


    print(f"{len(rules)} Sigma rules loaded")

    return rules
