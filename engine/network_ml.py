# detection_engine/network_ml.py

import numpy as np
from sklearn.ensemble import IsolationForest

model = IsolationForest(
    contamination=0.05,
    random_state=42
)

# dummy training baseline
training_data = np.array([
    [80,3],
    [443,4],
    [22,2],
    [53,1],
    [445,5],
    [3389,6]
])

model.fit(training_data)


def detect_network_anomaly(features):

    prediction = model.predict([features])

    if prediction[0] == -1:

        return "anomaly"

    return "normal"