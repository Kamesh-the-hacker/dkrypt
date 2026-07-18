"""
DKRYPT Base64 Decoder
Developed by Kamesh S
"""

import base64
import binascii
import re


class Base64Decoder:

    NAME = "base64"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if len(text) < 4:
            return False

        if len(text) % 4 != 0:
            return False

        if not re.fullmatch(
            r"[A-Za-z0-9+/]*={0,2}",
            text
        ):
            return False

        try:

            base64.b64decode(
                text,
                validate=True
            )

            return True

        except (
            Exception,
            binascii.Error
        ):

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return Base64Decoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not Base64Decoder.validate(text):
            raise ValueError("Invalid Base64 input.")

        decoded = base64.b64decode(
            text,
            validate=True
        )

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        return base64.b64encode(
            text.encode("utf-8")
        ).decode()

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Uses only valid Base64 characters."
        )

        reasons.append(
            "Length is divisible by 4."
        )

        if text.endswith("="):
            reasons.append(
                "Contains Base64 padding."
            )

        reasons.append(
            "Successfully validated."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Base64",
            "category": "Encoding",
            "reversible": True,
            "description": "RFC 4648 Base64 Encoding"
        }