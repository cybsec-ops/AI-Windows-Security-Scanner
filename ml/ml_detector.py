import os
import json
import math
import pefile
import numpy as np
import joblib

BASE = "C:/SecurityScanner"
MODEL_PATH = BASE + "/ml/model.pkl"
REPORT = BASE + "/reports/ml_result.json"

#########################################################
# entropy calculation
#########################################################

def entropy(data):

    if len(data) == 0:
        return 0

    freq = np.bincount(
        np.frombuffer(data,dtype=np.uint8)
    )

    probs = freq / len(data)

    probs = probs[probs > 0]

    return -np.sum(probs * np.log2(probs))

#########################################################
# feature extraction
#########################################################

def extract_features(file):

    try:

        pe = pefile.PE(file)

        size = os.path.getsize(file)

        with open(file,"rb") as f:

            data = f.read()

        features = {

            "size": size,

            "entropy": entropy(data),

            "sections": len(pe.sections),

            "imports": len(pe.DIRECTORY_ENTRY_IMPORT)
            if hasattr(pe,"DIRECTORY_ENTRY_IMPORT") else 0,

            "exports": len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
            if hasattr(pe,"DIRECTORY_ENTRY_EXPORT") else 0,

            "debug": int(hasattr(pe,"DIRECTORY_ENTRY_DEBUG"))

        }

        return features

    except:

        return None

#########################################################
# load model
#########################################################

model = joblib.load(MODEL_PATH)

#########################################################
# scan target directory
#########################################################

scan_path = "C:/Users"

results = []

for root,dirs,files in os.walk(scan_path):

    for file in files:

        if file.endswith(".exe"):

            full = os.path.join(root,file)

            f = extract_features(full)

            if f:

                X = np.array([
                    list(f.values())
                ])

                prediction = model.predict(X)[0]

                probability = max(
                    model.predict_proba(X)[0]
                )

                results.append({

                    "file": full,

                    "prediction":
                        "malicious"
                        if prediction==1
                        else "benign",

                    "confidence": float(probability),

                    "features": f

                })

#########################################################
# choose highest risk file
#########################################################

if len(results)>0:

    top = sorted(
        results,
        key=lambda x:x["confidence"],
        reverse=True
    )[0]

else:

    top = {

        "file":"none",
        "prediction":"benign",
        "confidence":0.0

    }

#########################################################
# save json
#########################################################

with open(REPORT,"w") as f:

    json.dump(top,f,indent=4)

print("Advanced ML scan complete")
print(top)