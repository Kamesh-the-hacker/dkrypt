"""
DKRYPT ZLIB Decoder
Developed by Kamesh S
"""

import zlib
import binascii


class ZlibDecoder:

    NAME = "zlib"

    @staticmethod
    def validate(text: str):

        text = text.strip().replace(" ", "")

        if len(text) < 4:
            return False

        try:

            data = bytes.fromhex(text)

            zlib.decompress(data)

            return True

        except (
            Exception,
            ValueError,
            binascii.Error
        ):

            return False

    @staticmethod
    def can_decode(text: str):

        return ZlibDecoder.validate(text)

    @staticmethod
    def decode(text: str):

        if not ZlibDecoder.validate(text):
            raise ValueError("Invalid ZLIB compressed data.")

        data = bytes.fromhex(
            text.replace(" ", "")
        )

        decoded = zlib.decompress(data)

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    @staticmethod
    def encode(text: str):

        compressed = zlib.compress(
            text.encode("utf-8")
        )

        return compressed.hex()

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Valid ZLIB compressed stream."
        )

        reasons.append(
            "Successfully decompressed."
        )

        reasons.append(
            "Decoded as UTF-8 text."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "ZLIB",
            "category": "Compression",
            "reversible": True,
            "description": "RFC 1950 ZLIB Compression"
        }