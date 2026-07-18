from pathlib import Path

import joblib
import numpy as np

from dkrypt.models.feature_extractor import FeatureExtractor


class Predictor:

    def __init__(self):

        root = Path(__file__).resolve().parents[2]

        self.model_path = root / "dkrypt_ai.pkl"

        if not self.model_path.exists():
            raise FileNotFoundError(
                f"AI model not found:\n{self.model_path}\n\nRun the trainer first."
            )

        self.model = joblib.load(self.model_path)

    def predict(self, text: str):

        if not isinstance(text, str):
            raise TypeError("Input must be a string.")

        text = text.strip()

        if not text:
            raise ValueError("Input cannot be empty.")

        features = FeatureExtractor.extract(text)

        features = np.array([features])

        prediction = self.model.predict(features)[0]

        probabilities = self.model.predict_proba(features)[0]

        classes = self.model.classes_

        confidence = float(np.max(probabilities) * 100)

        top_predictions = sorted(
            zip(classes, probabilities),
            key=lambda x: x[1],
            reverse=True
        )[:5]

        return {
            "prediction": prediction,
            "confidence": round(confidence, 2),
            "top5": [
                {
                    "label": label,
                    "confidence": round(prob * 100, 2)
                }
                for label, prob in top_predictions
            ]
        }

    def print_result(self, text: str):

        result = self.predict(text)

        print("\n" + "=" * 60)
        print("DKRYPT AI")
        print("=" * 60)

        print(f"\nPrediction : {result['prediction']}")
        print(f"Confidence : {result['confidence']} %")

        print("\nTop Predictions")
        print("-" * 60)

        for index, item in enumerate(result["top5"], start=1):
            print(
                f"{index}. {item['label']:<15} {item['confidence']:>6.2f}%"
            )

        print("=" * 60)

        return result


predictor = Predictor()


if __name__ == "__main__":

    while True:

        text = input("\nInput > ")

        if text.lower() in ["exit", "quit"]:
            break

        try:
            predictor.print_result(text)

        except Exception as e:
            print(f"\nError: {e}")