import numpy as np
from sklearn.ensemble import RandomForestClassifier
import joblib
from pathlib import Path

#######################################################
# dummy training data
#######################################################

X = np.array([

[120000,6.1,5,20,0,0],
[450000,7.8,7,2,0,0],
[230000,6.5,4,15,0,1],
[800000,7.9,8,1,0,0],
[150000,5.9,5,18,0,1]

])

y = np.array([

0,
1,
0,
1,
0

])

#######################################################
# train model
#######################################################

model = RandomForestClassifier()

model.fit(X,y)

joblib.dump(model, Path(__file__).resolve().parent / "model.pkl")

print("model.pkl created")
