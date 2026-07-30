import os

SUSPICIOUS_KEYWORDS = [

"powershell",
"cmd.exe",
"inject",
"keylogger",
"reverse_shell",
"mimikatz",
"meterpreter"

]

SUSPICIOUS_EXTENSIONS = [

".exe",
".dll",
".bat",
".ps1"

]


def suspicious_filename(file):

    name = os.path.basename(file).lower()

    for keyword in SUSPICIOUS_KEYWORDS:

        if keyword in name:

            return True

    return False


def suspicious_extension(file):

    for ext in SUSPICIOUS_EXTENSIONS:

        if file.lower().endswith(ext):

            return True

    return False


def heuristic_score(file):

    score = 0

    if suspicious_filename(file):

        score += 40

    if suspicious_extension(file):

        score += 20

    size = os.path.getsize(file)

    if size < 5000:

        score += 10

    if size > 50000000:

        score += 10

    return score


def is_suspicious(file):

    return heuristic_score(file) >= 40