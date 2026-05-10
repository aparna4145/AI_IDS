import pandas as pd
import numpy as np
import tensorflow as tf
import pickle

from sklearn.metrics import accuracy_score, confusion_matrix, classification_report

# -----------------------------
# Load Dataset
# -----------------------------

data = pd.read_csv("D:/IDS/CICIDS2017_sampled.csv")

data.columns = data.columns.str.strip()

# -----------------------------
# Split Features and Label
# -----------------------------

X = data.drop("Label", axis=1)
y = data["Label"]

# -----------------------------
# Clean Data (IMPORTANT FIX)
# -----------------------------

X.replace([np.inf, -np.inf], np.nan, inplace=True)

X.fillna(0, inplace=True)

# -----------------------------
# Load Scaler and Encoder
# -----------------------------

with open("D:/IDS/ml/scaler.pkl", "rb") as f:
    scaler = pickle.load(f)

with open("D:/IDS/ml/label_encoder.pkl", "rb") as f:
    encoder = pickle.load(f)

# -----------------------------
# Encode Labels
# -----------------------------

y_encoded = encoder.transform(y)

# -----------------------------
# Scale Features
# -----------------------------

X_scaled = scaler.transform(X)

# reshape for CNN-LSTM
X_reshaped = X_scaled.reshape(X_scaled.shape[0], X_scaled.shape[1], 1)

# -----------------------------
# Load Model
# -----------------------------

model = tf.keras.models.load_model("D:/IDS/ml/model.h5")

# -----------------------------
# Evaluate Model
# -----------------------------

loss, accuracy = model.evaluate(X_reshaped, y_encoded)

print("\nModel Accuracy:", accuracy)
print("Model Loss:", loss)

# -----------------------------
# Predictions
# -----------------------------

predictions = model.predict(X_reshaped)

y_pred = np.argmax(predictions, axis=1)

# -----------------------------
# Confusion Matrix
# -----------------------------

cm = confusion_matrix(y_encoded, y_pred)

print("\nConfusion Matrix:\n")
print(cm)

# -----------------------------
# Classification Report
# -----------------------------

print("\nClassification Report:\n")

print(classification_report(y_encoded, y_pred, target_names=encoder.classes_))