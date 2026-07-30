import joblib
import pefile
import os
import math

from engine.heuristics import is_suspicious


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(

    BASE_DIR,

    "ml_model",

    "model.pkl"

)


model = joblib.load(MODEL_PATH)


############################################################

def entropy(data):

    ent = 0

    for x in range(256):

        p = float(data.count(bytes([x]))) / len(data)

        if p > 0:

            ent += -p * math.log2(p)

    return ent


############################################################

def extract_features(file):

    try:

        pe = pefile.PE(file)

        with open(file,"rb") as f:

            data = f.read()

        imports = 0

        try:

            imports = len(pe.DIRECTORY_ENTRY_IMPORT)

        except:

            pass


        return [

            os.path.getsize(file),
            entropy(data),
            len(pe.sections),
            imports

        ]

    except:

        return None


############################################################

def detect(file):

    features = extract_features(file)

    if features is None:

        return "unknown"


    ml_prediction = model.predict([features])[0]

    heuristic_flag = is_suspicious(file)


    if ml_prediction == 1 and heuristic_flag:

        return "high_risk"

    elif ml_prediction == 1:

        return "medium_risk"

    elif heuristic_flag:

        return "low_risk"

    else:

        return "safe"