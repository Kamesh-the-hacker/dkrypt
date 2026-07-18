import string

from dkrypt.models.predictor import predictor
from dkrypt.decoders.manager import DecoderManager
from dkrypt.ai.validator import Validator


class MultiLayerAnalyzer:

    def is_plaintext(self, text: str):

        if not text:
            return False

        printable = sum(c in string.printable for c in text)

        return printable / len(text) >= 0.95

    def analyze(self, text, max_layers=20):

        layers = []

        current = text

        visited = set()

        for layer in range(1, max_layers + 1):

            # Prevent infinite loop
            if current in visited:

                layers.append({
                    "layer": layer,
                    "algorithm": "LOOP DETECTED",
                    "confidence": 100.0,
                    "input": current,
                    "decoded": current
                })

                break

            visited.add(current)

            # ---------------------------------
            # Rule-based detection first
            # ---------------------------------

            prediction = Validator.detect(current)

            if prediction is not None:

                confidence = 100.0

            else:

                result = predictor.predict(current)

                prediction = result["prediction"]
                confidence = result["confidence"]

            # ---------------------------------
            # Decode
            # ---------------------------------

            success, decoded = DecoderManager.decode(
                prediction,
                current
            )

            layers.append({
                "layer": layer,
                "algorithm": prediction.upper(),
                "confidence": confidence,
                "input": current,
                "decoded": decoded if success else None
            })

            if not success:
                break

            if decoded == current:
                break

            current = decoded

# ---------------------------------
# Check next layer
# ---------------------------------

            next_prediction = Validator.detect(current)

            if next_prediction is not None:

                if next_prediction.lower() == "plaintext":

                    layers.append({
                        "layer": layer + 1,
                        "algorithm": "PLAINTEXT",
                        "confidence": 100.0,
                        "input": current,
                        "decoded": current
                    })

                    break

                continue

            # ---------------------------------
            # AI fallback
            # ---------------------------------

            ai = predictor.predict(current)

            if (
                ai["prediction"].lower() == "plaintext"
                or (
                    self.is_plaintext(current)
                    and ai["confidence"] < 70
                )
            ):

                layers.append({
                    "layer": layer + 1,
                    "algorithm": "PLAINTEXT",
                    "confidence": 100.0,
                    "input": current,
                    "decoded": current
                })

                break

        return layers


multilayer = MultiLayerAnalyzer()