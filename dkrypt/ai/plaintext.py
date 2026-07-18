"""
DKRYPT Plaintext Detector
Developed by Kamesh S
"""

import string
import math


class PlaintextDetector:

    COMMON_WORDS = {
        "the", "hello", "hi", "world", "admin",
        "user", "password", "login", "name",
        "test", "sample", "json", "true",
        "false", "null", "http", "https",
        "kamesh", "dkrypt"
    }

    @staticmethod
    def printable_ratio(text: str):

        if not text:
            return 0.0

        printable = sum(
            c in string.printable
            for c in text
        )

        return printable / len(text)

    @staticmethod
    def ascii_ratio(text: str):

        if not text:
            return 0.0

        ascii_chars = sum(
            ord(c) < 128
            for c in text
        )

        return ascii_chars / len(text)

    @staticmethod
    def entropy(text: str):

        if not text:
            return 0.0

        freq = {}

        for c in text:
            freq[c] = freq.get(c, 0) + 1

        entropy = 0

        for count in freq.values():

            p = count / len(text)

            entropy -= p * math.log2(p)

        return entropy

    @staticmethod
    def dictionary_score(text: str):

        text = text.lower()

        score = 0

        for word in PlaintextDetector.COMMON_WORDS:

            if word in text:

                score += 1

        return score

    @staticmethod
    def is_plaintext(text: str):

        if not text:
            return False

        printable = PlaintextDetector.printable_ratio(text)

        ascii_score = PlaintextDetector.ascii_ratio(text)

        entropy = PlaintextDetector.entropy(text)

        dictionary = PlaintextDetector.dictionary_score(text)

        if printable < 0.95:
            return False

        if ascii_score < 0.95:
            return False

        if entropy > 7.5:
            return False

        if dictionary > 0:
            return True

        letters = sum(c.isalpha() for c in text)

        return letters >= len(text) * 0.5

    @staticmethod
    def analyze(text: str):

        return {
            "plaintext": PlaintextDetector.is_plaintext(text),
            "printable_ratio": round(
                PlaintextDetector.printable_ratio(text),
                3
            ),
            "ascii_ratio": round(
                PlaintextDetector.ascii_ratio(text),
                3
            ),
            "entropy": round(
                PlaintextDetector.entropy(text),
                3
            ),
            "dictionary_matches":
                PlaintextDetector.dictionary_score(text)
        }


plaintext = PlaintextDetector()