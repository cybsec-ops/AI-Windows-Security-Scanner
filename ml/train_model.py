import os
import math
import pefile
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import joblib

#########################################################
# feature extraction
#########################################################

def entropy(data):

    if len(data) == 0:
        return 0

    freq = np.bincount(np.frombuffer(data, dtype=np.uint8))

    probs = freq / len(data)

    probs = probs[probs > 0]

    return -np.sum(probs * np.log2(probs))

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
# dataset loading
#########################################################

malware_dir = "dataset/malware"
benign_dir = "dataset/benign"

rows = []

for path,label in [(malware_dir,1),(benign_dir,0)]:

    for file in os.listdir(path):

        full = os.path.join(path,file)

        f = extract_features(full)

        if f:

            f["label"] = label

            rows.append(f)

df = pd.DataFrame(rows)

#########################################################
# training
#########################################################

X = df.drop("label",axis=1)

y = df["label"]

model = RandomForestClassifier(
    n_estimators=150,
    max_depth=10
)

model.fit(X,y)

joblib.dump(model,"model.pkl")

print("Model trained")