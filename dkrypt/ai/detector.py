"""
DKRYPT Smart Detector
Developed by Kamesh S
"""

from dkrypt.ai.validator import Validator

try:
    from dkrypt.models.predictor import predictor
except Exception:
    predictor = None


class Detector:

    @staticmethod
    def detect(text: str):

        # -----------------------------
        # Rule-based detection first
        # -----------------------------

        rule = Validator.detect(text)

        if rule is not None:

            return {
                "algorithm": rule,
                "confidence": 100.0,
                "source": "validator"
            }

        # -----------------------------
        # AI fallback
        # -----------------------------

        if predictor is not None:

            try:

                result = predictor.predict(text)

                return {
                    "algorithm": result["prediction"],
                    "confidence": round(
                        result["confidence"],
                        2
                    ),
                    "source": "ai"
                }

            except Exception:

                pass

        # -----------------------------
        # Unknown
        # -----------------------------

        return {
            "algorithm": "unknown",
            "confidence": 0.0,
            "source": "none"
        }


detector = Detector()