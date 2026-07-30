import os
import pandas as pd
import numpy as np
import joblib
import pefile
import math

from sklearn.ensemble import RandomForestClassifier


DATASET_PATH = "../../dataset"

MODEL_PATH = "model.pkl"


########################################################
# entropy
########################################################

def entropy(data):

    occurences = [0]*256

    for b in data:

        occurences[b]+=1

    ent = 0

    for c in occurences:

        if c==0:
            continue

        p = c/len(data)

        ent -= p * math.log2(p)

    return ent


########################################################
# suspicious section detection
########################################################

def suspicious_sections(pe):

    suspicious = 0

    for s in pe.sections:

        name = s.Name.decode(errors="ignore").lower()

        if any(x in name for x in ["upx","packed","aspack"]):

            suspicious +=1

    return suspicious


########################################################
# feature extraction
########################################################

def extract_features(file):

    try:

        pe = pefile.PE(file)

        with open(file,"rb") as f:

            data = f.read()

        imports = 0

        try:

            imports = len(pe.DIRECTORY_ENTRY_IMPORT)

        except:

            imports = 0


        return {

            "file_size": os.path.getsize(file),
            "entropy": entropy(data),
            "num_sections": len(pe.sections),
            "num_imports": imports,
            "suspicious_sections": suspicious_sections(pe)

        }

    except:

        return None


########################################################
# dataset loading
########################################################

def build_dataset():

    rows = []

    labels = []


    for label,folder in enumerate(["benign","malware"]):

        path = os.path.join(DATASET_PATH,folder)

        for file in os.listdir(path):

            full_path = os.path.join(path,file)

            features = extract_features(full_path)

            if features:

                rows.append(features)

                labels.append(label)


    return pd.DataFrame(rows), labels


########################################################
# training
########################################################

df,y = build_dataset()

model = RandomForestClassifier()

model.fit(df,y)

joblib.dump(model, MODEL_PATH)

print("Model trained successfully")