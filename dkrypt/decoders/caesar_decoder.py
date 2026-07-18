"""
DKRYPT Caesar Cipher Decoder
Developed by Kamesh S
"""

import string


class CaesarDecoder:

    NAME = "caesar"

    @staticmethod
    def validate(text: str) -> bool:

        return len(text.strip()) > 0

    @staticmethod
    def can_decode(text: str) -> bool:

        return CaesarDecoder.validate(text)

    @staticmethod
    def decode(text: str, shift: int) -> str:

        output = ""

        for char in text:

            if char.isalpha():

                base = ord("A") if char.isupper() else ord("a")

                output += chr(
                    (ord(char) - base - shift) % 26 + base
                )

            else:

                output += char

        return output

    @staticmethod
    def encode(text: str, shift: int) -> str:

        output = ""

        for char in text:

            if char.isalpha():

                base = ord("A") if char.isupper() else ord("a")

                output += chr(
                    (ord(char) - base + shift) % 26 + base
                )

            else:

                output += char

        return output

    @staticmethod
    def brute_force(text: str):

        results = []

        for shift in range(26):

            results.append({
                "shift": shift,
                "text": CaesarDecoder.decode(text, shift)
            })

        return results

    @staticmethod
    def explain():

        return [
            "Classical Caesar substitution cipher.",
            "Supports all shifts (0-25).",
            "Can brute-force every possible shift."
        ]

    @staticmethod
    def info():

        return {
            "name": "Caesar Cipher",
            "category": "Classical Cipher",
            "reversible": True,
            "description": "Shift substitution cipher."
        }