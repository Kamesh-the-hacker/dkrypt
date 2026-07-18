"""
DKRYPT JWT Decoder
Developed by Kamesh S
"""

import base64
import json
import time


class JwtDecoder:

    NAME = "jwt"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        parts = text.split(".")

        if len(parts) != 3:
            return False

        try:

            JwtDecoder._decode_part(parts[0])
            JwtDecoder._decode_part(parts[1])

            return True

        except Exception:

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return JwtDecoder.validate(text)

    @staticmethod
    def _decode_part(part: str):

        padding = "=" * (-len(part) % 4)

        decoded = base64.urlsafe_b64decode(
            part + padding
        )

        return json.loads(
            decoded.decode(
                "utf-8",
                errors="replace"
            )
        )

    @staticmethod
    def decode(text: str):

        if not JwtDecoder.validate(text):
            raise ValueError("Invalid JWT Token.")

        header, payload, signature = text.split(".")

        return {
            "header": JwtDecoder._decode_part(header),
            "payload": JwtDecoder._decode_part(payload),
            "signature": signature
        }

    @staticmethod
    def encode():

        raise NotImplementedError(
            "JWT encoding is not implemented."
        )

    @staticmethod
    def explain(text: str):

        token = JwtDecoder.decode(text)

        reasons = []

        reasons.append(
            "Three JWT sections detected."
        )

        reasons.append(
            "Header decoded successfully."
        )

        reasons.append(
            "Payload decoded successfully."
        )

        payload = token["payload"]

        if "alg" in token["header"]:
            reasons.append(
                f"Algorithm: {token['header']['alg']}"
            )

        if "exp" in payload:

            exp = payload["exp"]

            if exp > time.time():

                reasons.append(
                    "Token is not expired."
                )

            else:

                reasons.append(
                    "Token has expired."
                )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "JWT",
            "category": "Token",
            "reversible": False,
            "description": "JSON Web Token Decoder"
        }