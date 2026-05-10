import pandas as pd
import numpy as np
import tensorflow as tf
import pickle
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
import warnings
warnings.filterwarnings('ignore')

print("Loading data...")
data = pd.read_csv("D:/IDS/test_mixed.csv")

data.columns = data.columns.str.strip()

X = data.drop("Label", axis=1)
y = data["Label"]

# Clean Data
X.replace([np.inf, -np.inf], np.nan, inplace=True)
X.fillna(0, inplace=True)

# Load Scaler and Encoder
print("Loading model components...")
with open("D:/IDS/ml/scaler.pkl", "rb") as f:
    scaler = pickle.load(f)

with open("D:/IDS/ml/label_encoder.pkl", "rb") as f:
    encoder = pickle.load(f)

# Encode Labels
y_encoded = encoder.transform(y)

# Scale Features
X_scaled = scaler.transform(X)

# Reshape for CNN-LSTM
X_reshaped = X_scaled.reshape(X_scaled.shape[0], X_scaled.shape[1], 1)

# Load Model
print("Loading model...")
model = tf.keras.models.load_model("D:/IDS/ml/model.h5")

# Evaluate Model
print("\nEvaluating model...")
loss, accuracy = model.evaluate(X_reshaped, y_encoded, verbose=0)

print(f"\n{'='*50}")
print(f"Model Accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")
print(f"Model Loss: {loss:.4f}")
print(f"{'='*50}")

# Predictions
print("\nGenerating predictions...")
predictions = model.predict(X_reshaped, verbose=0)
y_pred = np.argmax(predictions, axis=1)

# Confusion Matrix
print("\nConfusion Matrix:")
print("="*50)
cm = confusion_matrix(y_encoded, y_pred)
print(cm)

# Get class names
class_names = encoder.classes_
print(f"\nClass labels: {list(class_names)}")

# Classification Report
print("\n" + "="*50)
print("Classification Report:")
print("="*50)
print(classification_report(y_encoded, y_pred, target_names=encoder.classes_))
