import pandas as pd

print("Creating 100% safe dataset...")

# Load dataset
df = pd.read_csv("CICIDS2017_sampled.csv")

# Clean column names
df.columns = df.columns.str.strip()

# Normalize label text
df["Label"] = df["Label"].str.strip().str.upper()

# Select only BENIGN traffic
safe_data = df[df["Label"] == "BENIGN"]

# Take first 150 rows
safe_sample = safe_data.head(150)

# Save dataset
safe_sample.to_csv("test_safe.csv", index=False)

print("test_safe.csv created successfully")