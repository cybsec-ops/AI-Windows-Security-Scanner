import pandas as pd
import matplotlib.pyplot as plt

alerts = pd.read_json("../logs/alerts.json", lines=True)

severity_map = {

"low":1,
"medium":2,
"high":3,
"critical":4

}

alerts["score"] = alerts["severity"].map(severity_map)

plt.figure()

alerts["score"].value_counts().plot(kind="bar")

plt.title("Threat Severity Distribution")

plt.xlabel("Severity Level")

plt.ylabel("Count")

plt.show()