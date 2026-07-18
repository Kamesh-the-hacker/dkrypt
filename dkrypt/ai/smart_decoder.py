"""
DKRYPT Smart Decoder
Developed by Kamesh S
"""

from dkrypt.ai.detector import detector
from dkrypt.ai.validator import Validator
from dkrypt.models.confidence import Confidence
from dkrypt.decoders.manager import DecoderManager


class SmartDecoder:

    @staticmethod
    def decode(text: str):

        # -----------------------------
        # Rule-based detection
        # -----------------------------

        validator_algorithm = Validator.detect(text)

        # -----------------------------
        # AI detection
        # -----------------------------

        result = detector.detect(text)

        algorithm = result["algorithm"]
        ai_confidence = result["confidence"]

        # -----------------------------
        # Confidence
        # -----------------------------

        confidence = Confidence.calculate(
            validator_algorithm,
            algorithm,
            ai_confidence
        )

        # -----------------------------
        # Decode
        # -----------------------------

        success, output = DecoderManager.decode(
            algorithm,
            text
        )

        if not success:

            return {
                "success": False,
                "algorithm": algorithm,
                "decoded": None,
                "error": output,
                "confidence": confidence
            }

        # -----------------------------
        # Verify output
        # -----------------------------

        changed = output != text

        return {
            "success": True,
            "algorithm": algorithm,
            "decoded": output,
            "changed": changed,
            "confidence": confidence
        }


smart_decoder = SmartDecoder()