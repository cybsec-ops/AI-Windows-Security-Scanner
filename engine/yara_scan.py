import yara
import os

############################################################
# GET PROJECT ROOT
############################################################

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

RULES_PATH = os.path.join(BASE_DIR, "yara_rules")

RULE_FILES = [

    "ransomware_rule.yar",
    "trojan_rule.yar",
    "spyware_rule.yar"

]

############################################################

def load_rules():

    rule_paths = {}

    for rule in RULE_FILES:

        full_path = os.path.join(RULES_PATH, rule)

        if os.path.exists(full_path):

            rule_paths[rule] = full_path

        else:

            print("Missing YARA rule:", full_path)


    if len(rule_paths) == 0:

        print("No YARA rules found")

        return None


    return yara.compile(filepaths=rule_paths)

############################################################

rules = load_rules()

############################################################

def scan_file(file_path):

    if rules is None:

        return []


    try:

        matches = rules.match(file_path)

        return [str(m) for m in matches]


    except Exception as e:

        print("YARA scan error:", e)

        return []