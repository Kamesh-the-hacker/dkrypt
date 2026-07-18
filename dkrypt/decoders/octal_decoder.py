"""
DKRYPT Octal Decoder
Developed by Kamesh S
"""

import re


class OctalDecoder:

    NAME = "octal"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if not text:
            return False

        # Remove spaces
        cleaned = text.replace(" ", "")

        # Only octal digits
        if not re.fullmatch(r"[0-7]+", cleaned):
            return False

        # Space-separated octal bytes
        if " " in text:

            for token in text.split():

                if not re.fullmatch(r"[0-7]{1,3}", token):
                    return False

            return True

        # Continuous octal string
        return len(cleaned) % 3 == 0

    @staticmethod
    def can_decode(text: str) -> bool:

        return OctalDecoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not OctalDecoder.validate(text):
            raise ValueError("Invalid Octal input.")

        text = text.strip()

        chars = []

        if " " in text:

            numbers = text.split()

        else:

            numbers = [
                text[i:i+3]
                for i in range(0, len(text), 3)
            ]

        for number in numbers:

            chars.append(
                chr(int(number, 8))
            )

        return "".join(chars)

    @staticmethod
    def encode(text: str) -> str:

        return " ".join(
            format(ord(c), "03o")
            for c in text
        )

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Contains only octal digits (0-7)."
        )

        if " " in text:
            reasons.append(
                "Space-separated octal values detected."
            )
        else:
            reasons.append(
                "Continuous octal stream detected."
            )

        reasons.append(
            "Successfully decoded."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Octal",
            "category": "Encoding",
            "reversible": True,
            "description": "ASCII Octal Encoding"
        }