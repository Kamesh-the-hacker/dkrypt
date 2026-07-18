from pathlib import Path

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

from dkrypt.models.feature_extractor import FeatureExtractor


# --------------------------------------------------
# Paths
# --------------------------------------------------

ROOT_DIR = Path(__file__).resolve().parents[2]

DATASET_DIR = ROOT_DIR / "dataset"

MODEL_PATH = ROOT_DIR / "dkrypt_ai.pkl"


# --------------------------------------------------
# Load Dataset
# --------------------------------------------------

X = []
y = []

print("=" * 60)
print("DKRYPT AI TRAINER")
print("=" * 60)

print("\nLoading datasets...\n")

for file in sorted(DATASET_DIR.glob("*.txt")):

    label = file.stem

    print(f"Loading {label:<15}", end="")

    count = 0

    with open(file, "r", encoding="utf-8") as f:

        for line in f:

            line = line.strip()

            if not line:
                continue

            X.append(
                FeatureExtractor.extract(line)
            )

            y.append(label)

            count += 1

    print(f"{count} samples")


X = np.array(X)

y = np.array(y)


print("\n" + "=" * 60)
print(f"Total Samples : {len(X)}")
print(f"Total Classes : {len(set(y))}")
print("=" * 60)


# --------------------------------------------------
# Split Dataset
# --------------------------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)


# --------------------------------------------------
# Train Model
# --------------------------------------------------

print("\nTraining AI Model...\n")

model = RandomForestClassifier(

    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    random_state=42,
    n_jobs=-1

)

model.fit(X_train, y_train)


# --------------------------------------------------
# Evaluate
# --------------------------------------------------

predictions = model.predict(X_test)

accuracy = accuracy_score(
    y_test,
    predictions
)

print("=" * 60)
print("Training Complete")
print("=" * 60)

print(f"Accuracy : {accuracy*100:.2f}%")

print("\nClassification Report\n")

print(
    classification_report(
        y_test,
        predictions
    )
)


# --------------------------------------------------
# Save Model
# --------------------------------------------------

joblib.dump(
    model,
    MODEL_PATH,
    compress=3
)

print("=" * 60)
print("Model Saved Successfully")
print(MODEL_PATH)
print("=" * 60)