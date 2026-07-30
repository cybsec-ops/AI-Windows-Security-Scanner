import os
import hashlib
import requests
from dotenv import load_dotenv


load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

BASE_URL = "https://www.virustotal.com/api/v3/files/"


############################################################
# HASH FILE
############################################################

def file_hash(filepath):

    sha256 = hashlib.sha256()

    try:

        with open(filepath,"rb") as f:

            for chunk in iter(lambda: f.read(4096), b""):

                sha256.update(chunk)

        return sha256.hexdigest()

    except:

        return None


############################################################
# QUERY VIRUSTOTAL
############################################################

def scan_hash(filepath):

    if API_KEY is None:

        return {

            "error": "API key missing"

        }


    sha256 = file_hash(filepath)

    if sha256 is None:

        return {

            "error": "file hash failed"

        }


    url = BASE_URL + sha256


    headers = {

        "x-apikey": API_KEY

    }


    try:

        response = requests.get(url, headers=headers, timeout=(3.05, 10))


        if response.status_code == 200:

            data = response.json()

            stats = data["data"]["attributes"]["last_analysis_stats"]

            malicious = stats.get("malicious", 0)

            suspicious = stats.get("suspicious", 0)

            harmless = stats.get("harmless", 0)


            return {

                "hash": sha256,

                "malicious": malicious,

                "suspicious": suspicious,

                "harmless": harmless,

                "source": "VirusTotal"

            }


        else:

            return {

                "error": "hash not found",

                "status_code": response.status_code

            }


    except requests.RequestException:

        return {

            "error": "threat-intelligence provider request failed"

        }
