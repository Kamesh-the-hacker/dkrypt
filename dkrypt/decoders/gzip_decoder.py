"""
DKRYPT GZIP Decoder
Developed by Kamesh S
"""

import gzip
import io
import binascii


class GzipDecoder:

    NAME = "gzip"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip().replace(" ", "")

        try:

            data = bytes.fromhex(text)

            gzip.decompress(data)

            return True

        except Exception:

            return False

    @staticmethod
    def can_decode(text: str) -> bool:

        return GzipDecoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not GzipDecoder.validate(text):
            raise ValueError("Invalid GZIP data.")

        data = bytes.fromhex(
            text.replace(" ", "")
        )

        decoded = gzip.decompress(data)

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str) -> str:

        compressed = gzip.compress(
            text.encode("utf-8")
        )

        return compressed.hex()

    @staticmethod
    def explain(text: str):

        return [
            "Valid GZIP compressed stream.",
            "Successfully decompressed.",
            "Decoded as UTF-8 text."
        ]

    @staticmethod
    def info():

        return {
            "name": "GZIP",
            "category": "Compression",
            "reversible": True,
            "description": "RFC 1952 GZIP Compression"
        }