"""
DKRYPT Report Engine
Developed by Kamesh S
"""

from dkrypt.ai.detector import detector
from dkrypt.ai.plaintext import plaintext
from dkrypt.ai.risk import risk
from dkrypt.ai.suggestions import suggestions
from dkrypt.models.explain import explain
from dkrypt.decoders.manager import DecoderManager


class ReportEngine:

    @staticmethod
    def analyze(text: str):

        detection = detector.detect(text)

        algorithm = detection["algorithm"]
        confidence = detection["confidence"]
        source = detection["source"]

        decoded = None
        success = False

        if algorithm != "unknown":

            success, decoded = DecoderManager.decode(
                algorithm,
                text
            )

        report = {
            "input": text,

            "detection": {
                "algorithm": algorithm,
                "confidence": confidence,
                "source": source
            },

            "decoded": {
                "success": success,
                "output": decoded if success else None
            },

            "plaintext": plaintext.analyze(
                decoded if success else text
            ),

            "explanation": explain.explain(
                text,
                algorithm
            ),

            "suggestion": suggestions.get(
                algorithm
            ),

            "risk": risk.analyze(
                algorithm
            )
        }

        return report


report_engine = ReportEngine()