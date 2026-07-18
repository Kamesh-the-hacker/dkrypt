"""
DKRYPT Base58 Decoder
Developed by Kamesh S
"""

import base58


class Base58Decoder:

    NAME = "base58"

    ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if len(text) < 2:
            return False

        if any(c not in Base58Decoder.ALPHABET for c in text):
            return False

        try:

            base58.b58decode(text)

            return True

        except Exception:

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return Base58Decoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not Base58Decoder.validate(text):
            raise ValueError("Invalid Base58 input.")

        decoded = base58.b58decode(text)

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        return base58.b58encode(
            text.encode("utf-8")
        ).decode()

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Uses valid Base58 alphabet."
        )

        reasons.append(
            "Does not contain 0, O, I or l."
        )

        reasons.append(
            "Successfully decoded."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Base58",
            "category": "Encoding",
            "reversible": True,
            "description": "Bitcoin Base58 Encoding"
        }