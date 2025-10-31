import pandas as pd
import numpy as np
import hashlib
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

# 🔹 Feature Extraction from Hash
def extract_hash_features(hash_value):
    """Convert SHA-256 hash into numerical features."""
    return {
        "hash_length": len(hash_value),
        "first_8_chars": int(hash_value[:8], 16),
        "last_8_chars": int(hash_value[-8:], 16),
        "digit_count": sum(c.isdigit() for c in hash_value),
        "letter_count": sum(c.isalpha() for c in hash_value),
        "entropy": -sum(p * np.log2(p) for p in np.bincount([int(c, 16) for c in hash_value], minlength=16) / len(hash_value) if p > 0)
    }

# 🔹 Load Malware Dataset
df = pd.read_csv("MalwareDataset.csv")  # Ensure this file exists
# 🔹 Convert Hashes to Features
feature_data = [extract_hash_features(h) for h in df["hash"]]
feature_df = pd.DataFrame(feature_data)

# 🔹 Add Classification Labels
feature_df["label"] = df["classification"].map({"malware": 1, "benign": 0})  # Convert labels to 0/1
feature_df.to_csv("feature_df_before.csv", index=False)  # Save the feature data
feature_df = feature_df.dropna()  # Remove rows with missing values
feature_df.to_csv("feature_df_after.csv", index=False)  # Save the cleaned data
# 🔹 Split Dataset into Train & Test
X = feature_df.drop(columns=["label"])
y = feature_df["label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 🔹 Train ML Model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# 🔹 Evaluate Model
y_pred = model.predict(X_test)
print(f"✅ Model Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%")

# 🔹 Save the Model
joblib.dump(model, "malware_hash_classifier.pkl")
print("✅ ML Model saved as 'malware_hash_classifier.pkl'")
