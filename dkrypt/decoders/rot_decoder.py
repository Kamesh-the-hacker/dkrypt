"""
DKRYPT ROT Decoder
Developed by Kamesh S
"""


class RotDecoder:

    NAME = "rot"

    @staticmethod
    def validate(text: str):

        return len(text.strip()) > 0

    @staticmethod
    def can_decode(text: str):

        return RotDecoder.validate(text)

    @staticmethod
    def decode(text: str, shift: int = 13):

        output = ""

        for char in text:

            if char.isalpha():

                if char.isupper():

                    output += chr(
                        (ord(char) - 65 - shift) % 26 + 65
                    )

                else:

                    output += chr(
                        (ord(char) - 97 - shift) % 26 + 97
                    )

            else:

                output += char

        return output

    @staticmethod
    def encode(text: str, shift: int = 13):

        output = ""

        for char in text:

            if char.isalpha():

                if char.isupper():

                    output += chr(
                        (ord(char) - 65 + shift) % 26 + 65
                    )

                else:

                    output += chr(
                        (ord(char) - 97 + shift) % 26 + 97
                    )

            else:

                output += char

        return output

    @staticmethod
    def brute_force(text: str):

        results = []

        for shift in range(1, 26):

            results.append({
                "shift": shift,
                "text": RotDecoder.decode(
                    text,
                    shift
                )
            })

        return results

    @staticmethod
    def explain():

        return [
            "ROT (Rotation) substitution cipher.",
            "Supports ROT1 through ROT25.",
            "Can brute-force all 25 shifts."
        ]

    @staticmethod
    def info():

        return {
            "name": "ROT Cipher",
            "category": "Classical Cipher",
            "reversible": True,
            "description": "ROT1 - ROT25 Decoder"
        }