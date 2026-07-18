"""
DKRYPT AI Flag Detector
Developed by Kamesh S
"""

import re
import string


class AIFlagDetector:

    GENERIC = re.compile(
        r"[A-Za-z][A-Za-z0-9_]{2,32}\{[^{}\n]{1,300}\}"
    )

    @staticmethod
    def score(candidate):

        score = 0

        # Has balanced braces
        if "{" in candidate and "}" in candidate:
            score += 25

        # Prefix length
        prefix = candidate.split("{")[0]

        if 3 <= len(prefix) <= 32:
            score += 20

        # Printable
        if all(c in string.printable for c in candidate):
            score += 15

        # No spaces
        if " " not in candidate:
            score += 10

        # Content length
        content = candidate.split("{", 1)[1].rstrip("}")

        if 5 <= len(content) <= 200:
            score += 15

        # Mostly alphanumeric / underscore
        good = sum(
            c.isalnum() or c in "_-"
            for c in content
        )

        if len(content) > 0:

            ratio = good / len(content)

            score += int(ratio * 15)

        return min(score, 100)

    @staticmethod
    def analyze(text):

        found = []

        for match in AIFlagDetector.GENERIC.findall(text):

            score = AIFlagDetector.score(match)

            if score >= 70:

                found.append({

                    "candidate": match,

                    "confidence": score

                })

        return sorted(

            found,

            key=lambda x: x["confidence"],

            reverse=True

        )


flag_ai = AIFlagDetector()