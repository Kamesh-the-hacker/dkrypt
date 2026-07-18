"""
DKRYPT Recursive Multi-Layer Engine
Developed by Kamesh S
"""

from dkrypt.ai.detector import detector
from dkrypt.decoders.manager import DecoderManager


class MultiLayerEngine:

    def analyze(self, text, max_layers=20):

        current = text

        history = []

        visited = set()

        while True:

            # Prevent infinite loop
            if current in visited:

                history.append({
                    "layer": len(history) + 1,
                    "algorithm": "LOOP DETECTED",
                    "confidence": 100.0,
                    "decoded": current
                })

                break

            visited.add(current)

            # -------------------------------
            # Stop if plaintext is reached
            # -------------------------------

            analysis = plaintext.analyze(current)

            if analysis["plaintext"]:

                history.append({
                    "layer": len(history) + 1,
                    "algorithm": "PLAINTEXT",
                    "confidence": 100.0,
                    "decoded": current
                })

                break

            # -------------------------------
            # Detect algorithm
            # -------------------------------

            detection = detector.detect(current)

            algorithm = detection["algorithm"]
            confidence = detection["confidence"]
            source = detection["source"]

            if algorithm == "unknown":

                history.append({
                    "layer": len(history) + 1,
                    "algorithm": "UNKNOWN",
                    "confidence": confidence,
                    "decoded": current
                })

                break

            # -------------------------------
            # Decode
            # -------------------------------

            success, decoded = DecoderManager.decode(
                algorithm,
                current
            )

            history.append({
                "layer": len(history),
                "algorithm": algorithm.upper(),
                "confidence": confidence,
                "source": source,
                "decoded": decoded if success else None
            })

            if not success:
                break

            if decoded == current:
                break

            current = decoded

            if len(history) >= max_layers:

                history.append({
                    "layer": len(history) + 1,
                    "algorithm": "MAXIMUM DEPTH",
                    "confidence": 100.0,
                    "decoded": current
                })

                break

        return history


engine = MultiLayerEngine()