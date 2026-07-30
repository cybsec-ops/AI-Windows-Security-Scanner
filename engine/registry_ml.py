import pandas as pd
import joblib

MODEL_PATH = "detection_engine/ml_model/registry_model.pkl"

model = joblib.load(MODEL_PATH)

def extract_features(registry_value):

    return [

        len(registry_value),

        registry_value.count(".exe"),

        registry_value.count("AppData"),

        registry_value.count("Temp"),

        registry_value.count("powershell")

    ]


def predict_registry_anomaly(value):

    features = pd.DataFrame([extract_features(value)])

    prediction = model.predict(features)[0]

    return prediction