"""
DKRYPT Base32 Decoder
Developed by Kamesh S
"""

import base64
import binascii


class Base32Decoder:

    NAME = "base32"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip().replace(" ", "").upper()

        if len(text) < 8:
            return False

        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="

        if any(c not in alphabet for c in text):
            return False

        try:

            base64.b32decode(
                text,
                casefold=True
            )

            return True

        except (
            Exception,
            binascii.Error
        ):

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return Base32Decoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not Base32Decoder.validate(text):
            raise ValueError("Invalid Base32 input.")

        decoded = base64.b32decode(
            text.strip().replace(" ", "").upper(),
            casefold=True
        )

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        return base64.b32encode(
            text.encode("utf-8")
        ).decode()

    @staticmethod
    def explain(text: str):

        reasons = [
            "Uses Base32 alphabet (A-Z, 2-7).",
            "Successfully validated."
        ]

        if "=" in text:
            reasons.append("Contains Base32 padding.")

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Base32",
            "category": "Encoding",
            "reversible": True,
            "description": "RFC 4648 Base32 Encoding"
        }