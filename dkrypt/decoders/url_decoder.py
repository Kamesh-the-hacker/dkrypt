"""
DKRYPT URL Decoder
Developed by Kamesh S
"""

import urllib.parse
import re


class UrlDecoder:

    NAME = "url"

    @staticmethod
    def validate(text: str):

        text = text.strip()

        if not text:
            return False

        # Percent encoding
        if re.search(r"%[0-9A-Fa-f]{2}", text):
            return True

        # '+' used as space
        if "+" in text:
            return True

        return False

    @staticmethod
    def can_decode(text: str):

        return UrlDecoder.validate(text)

    @staticmethod
    def decode(text: str):

        if not UrlDecoder.validate(text):
            raise ValueError("Invalid URL encoded input.")

        return urllib.parse.unquote_plus(text)

    @staticmethod
    def encode(text: str):

        return urllib.parse.quote_plus(text)

    @staticmethod
    def explain(text: str):

        reasons = []

        if "%" in text:
            reasons.append(
                "Contains percent-encoded characters."
            )

        if "+" in text:
            reasons.append(
                "Contains '+' used as space."
            )

        reasons.append(
            "Successfully URL decoded."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "URL Encoding",
            "category": "Encoding",
            "reversible": True,
            "description": "Percent Encoding (RFC 3986)"
        }