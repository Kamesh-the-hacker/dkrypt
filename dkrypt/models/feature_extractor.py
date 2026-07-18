import math
import string
from collections import Counter

import numpy as np


class FeatureExtractor:

    @staticmethod
    def entropy(text: str) -> float:
        if not text:
            return 0.0

        counts = Counter(text)
        total = len(text)

        value = 0.0

        for count in counts.values():
            p = count / total
            value -= p * math.log2(p)

        return value

    @staticmethod
    def extract(text: str):

        length = len(text)

        uppercase = sum(c.isupper() for c in text)
        lowercase = sum(c.islower() for c in text)
        digits = sum(c.isdigit() for c in text)
        spaces = sum(c.isspace() for c in text)

        special = length - uppercase - lowercase - digits - spaces

        unique = len(set(text))

        base64_chars = sum(
            c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
            for c in text
        )

        hex_chars = sum(
            c in string.hexdigits
            for c in text
        )

        binary_chars = sum(
            c in "01"
            for c in text
        )

        return np.array([
            length,
            uppercase,
            lowercase,
            digits,
            spaces,
            special,
            unique,
            base64_chars,
            hex_chars,
            binary_chars,
            text.count("."),
            text.count("="),
            text.count("+"),
            text.count("/"),
            FeatureExtractor.entropy(text)
        ], dtype=float)