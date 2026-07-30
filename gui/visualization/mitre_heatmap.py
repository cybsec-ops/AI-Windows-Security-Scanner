import json
import pandas as pd
import matplotlib.pyplot as plt

with open("../soc/mitre_mapping.json") as f:

    mitre_data = json.load(f)

df = pd.DataFrame(

    list(mitre_data.items()),

    columns=["behavior","technique"]

)

counts = df["technique"].value_counts()

plt.figure()

counts.plot(kind="bar")

plt.title("MITRE ATT&CK Coverage")

plt.xlabel("Technique")

plt.ylabel("Detections")

plt.show()