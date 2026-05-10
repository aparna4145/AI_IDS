import pandas as pd
import numpy as np
import os
import pickle
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Conv1D, MaxPooling1D, LSTM, Dense, Dropout

# 1. Load Data
base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
data_path = os.path.join(base_dir, "CICIDS2017_sampled.csv")
print("Loading data...")
df = pd.read_csv(data_path)

# 2. Preprocessing
print("Preprocessing data...")
# Strip leading/trailing spaces from column names
df.columns = df.columns.str.strip()

# Handle missing or infinite values
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

# Separate features and labels
X = df.drop(columns=['Label'])
y = df['Label']

# Encode Labels
print("Encoding labels...")
encoder = LabelEncoder()
y_encoded = encoder.fit_transform(y)
num_classes = len(encoder.classes_)

# Split data before scaling to avoid data leakage
X_train, X_test, y_train, y_test = train_test_split(X, y_encoded, test_size=0.2, random_state=42)

# Scale Features
print("Scaling features...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# Reshape for CNN-LSTM input shape: (samples, time_steps, features)
# Here, we treat the 78 features as sequential time_steps of 1 feature, or 1 time step of 78 features.
# A common approach for tabular data in CNN1D is (samples, features, 1)
X_train = X_train_scaled.reshape(X_train_scaled.shape[0], X_train_scaled.shape[1], 1)
X_test = X_test_scaled.reshape(X_test_scaled.shape[0], X_test_scaled.shape[1], 1)

# 3. Model Definition
print("Defining CNN-LSTM Architecture...")
model = Sequential()
model.add(Conv1D(filters=64, kernel_size=3, activation='relu', input_shape=(X_train.shape[1], 1)))
model.add(MaxPooling1D(pool_size=2))
model.add(Dropout(0.2))

model.add(LSTM(64, return_sequences=False))
model.add(Dropout(0.2))

model.add(Dense(32, activation='relu'))
model.add(Dense(num_classes, activation='softmax'))

model.compile(optimizer='adam', loss='sparse_categorical_crossentropy', metrics=['accuracy'])
model.summary()

# 4. Training
print("Training model...")
# Using a small number of epochs for faster execution in this demo
history = model.fit(X_train, y_train, epochs=3, batch_size=256, validation_split=0.2)

# 5. Evaluate
print("Evaluating on test set...")
loss, accuracy = model.evaluate(X_test, y_test)
print(f"Test Accuracy: {accuracy * 100:.2f}%")

# 6. Save Model and Encoders
print("Saving artifacts...")
model.save(os.path.join(base_dir, "ml", "model.h5"))
with open(os.path.join(base_dir, "ml", "scaler.pkl"), "wb") as f:
    pickle.dump(scaler, f)
with open(os.path.join(base_dir, "ml", "label_encoder.pkl"), "wb") as f:
    pickle.dump(encoder, f)

print(f"Training pipeline completed successfully! Artifacts saved in {os.path.join(base_dir, 'ml')}")
