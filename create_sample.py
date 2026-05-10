import pandas as pd
print("Creating a small test sample for UI validation...")
# Read first 150 rows. 150 rows is small enough to be fast, but large enough for the chart to look good.
df = pd.read_csv("d:/IDS/CICIDS2017_sampled.csv", nrows=150)
df.to_csv("d:/IDS/test_sample.csv", index=False)
print("Saved 150-row sample to d:/IDS/test_sample.csv")
