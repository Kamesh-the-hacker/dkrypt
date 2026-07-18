"""
DKRYPT Base85 Decoder
Developed by Kamesh S
"""

import base64
import binascii


class Base85Decoder:

    NAME = "base85"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if len(text) < 5:
            return False

        try:

            decoded = base64.b85decode(text)

            # Must decode into something
            if len(decoded) == 0:
                return False

            return True

        except (
            Exception,
            binascii.Error,
            ValueError
        ):

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return Base85Decoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not Base85Decoder.validate(text):
            raise ValueError("Invalid Base85 input.")

        decoded = base64.b85decode(text)

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        return base64.b85encode(
            text.encode("utf-8")
        ).decode()

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Successfully decoded as Base85."
        )

        reasons.append(
            "Uses Base85 encoding."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Base85",
            "category": "Encoding",
            "reversible": True,
            "description": "RFC 1924 / Python Base85 Encoding"
        }