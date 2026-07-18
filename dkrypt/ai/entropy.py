"""
DKRYPT Entropy Analyzer
Developed by Kamesh S
"""

import math
from collections import Counter


class EntropyAnalyzer:

    @staticmethod
    def calculate(data: bytes):

        if not data:
            return 0.0

        counts = Counter(data)

        total = len(data)

        entropy = 0.0

        for count in counts.values():

            p = count / total

            entropy -= p * math.log2(p)

        return round(entropy, 4)

    @staticmethod
    def classify(entropy: float):

        if entropy < 3:
            return "Very Low"

        elif entropy < 5:
            return "Low"

        elif entropy < 6.5:
            return "Medium"

        elif entropy < 7.5:
            return "High"

        return "Very High"

    @staticmethod
    def recommendation(entropy: float):

        if entropy >= 7.5:
            return (
                "Likely encrypted, compressed, "
                "or packed data."
            )

        if entropy >= 6.5:
            return (
                "Possibly compressed or packed."
            )

        if entropy >= 5:
            return (
                "Appears to be normal binary data."
            )

        return (
            "Likely plain text or structured data."
        )

    @staticmethod
    def analyze(data: bytes):

        value = EntropyAnalyzer.calculate(data)

        return {
            "entropy": value,
            "classification":
                EntropyAnalyzer.classify(value),
            "recommendation":
                EntropyAnalyzer.recommendation(value)
        }


entropy = EntropyAnalyzer()