"""
DKRYPT Hex Decoder
Developed by Kamesh S
"""

import re
import string


class HexDecoder:

    NAME = "hex"

    @staticmethod
    def _clean(text: str):

        return (
            text.strip()
            .replace("0x", "")
            .replace("0X", "")
            .replace(" ", "")
            .replace("\n", "")
            .replace("\r", "")
            .replace("\t", "")
        )

    @staticmethod
    def validate(text: str) -> bool:

        cleaned = HexDecoder._clean(text)

        if len(cleaned) < 2:
            return False

        if len(cleaned) % 2 != 0:
            return False

        return all(c in string.hexdigits for c in cleaned)

    @staticmethod
    def can_decode(text: str) -> bool:

        return HexDecoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not HexDecoder.validate(text):
            raise ValueError("Invalid Hex input.")

        cleaned = HexDecoder._clean(text)

        decoded = bytes.fromhex(cleaned)

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        return text.encode(
            "utf-8"
        ).hex()

    @staticmethod
    def explain(text: str):

        reasons = []

        cleaned = HexDecoder._clean(text)

        reasons.append(
            "Contains only hexadecimal characters."
        )

        reasons.append(
            "Length is even."
        )

        if " " in text:
            reasons.append(
                "Space-separated hexadecimal bytes detected."
            )

        if "0x" in text.lower():
            reasons.append(
                "0x hexadecimal notation detected."
            )

        reasons.append(
            "Successfully decoded."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Hexadecimal",
            "category": "Encoding",
            "reversible": True,
            "description": "Base-16 hexadecimal encoding."
        }