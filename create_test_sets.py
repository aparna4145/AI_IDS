import pandas as pd

print("Loading dataset...")

df = pd.read_csv("CICIDS2017_sampled.csv")

df.columns = df.columns.str.strip()

benign = df[df["Label"] == "BENIGN"]
attacks = df[df["Label"] != "BENIGN"]

# Mostly normal traffic
normal_sample = pd.concat([
    benign.sample(140),
    attacks.sample(10)
])

normal_sample.to_csv("test_normal.csv", index=False)

# Mostly attack traffic
attack_sample = pd.concat([
    benign.sample(30),
    attacks.sample(120)
])

attack_sample.to_csv("test_attack.csv", index=False)

# Balanced traffic
mixed_sample = pd.concat([
    benign.sample(75),
    attacks.sample(75)
])

mixed_sample.to_csv("test_mixed.csv", index=False)

print("Test datasets created successfully!")