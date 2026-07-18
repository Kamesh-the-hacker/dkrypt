"""
DKRYPT Binary Decoder
Developed by Kamesh S
"""


class BinaryDecoder:

    NAME = "binary"

    @staticmethod
    def validate(text: str) -> bool:

        text = text.strip()

        if not text:
            return False

        # Remove spaces
        cleaned = text.replace(" ", "")

        # Only 0 and 1
        if any(c not in "01" for c in cleaned):
            return False

        # Must be multiple of 8 bits
        if len(cleaned) % 8 != 0:
            return False

        return True

    @staticmethod
    def can_decode(text: str) -> bool:

        return BinaryDecoder.validate(text)

    @staticmethod
    def decode(text: str) -> str:

        if not BinaryDecoder.validate(text):
            raise ValueError("Invalid Binary input.")

        cleaned = text.replace(" ", "")

        output = []

        for i in range(0, len(cleaned), 8):

            byte = cleaned[i:i + 8]

            output.append(
                chr(int(byte, 2))
            )

        return "".join(output)

    @staticmethod
    def encode(text: str) -> str:

        return " ".join(
            format(ord(c), "08b")
            for c in text
        )

    @staticmethod
    def explain(text: str):

        reasons = []

        reasons.append(
            "Contains only binary digits (0 and 1)."
        )

        reasons.append(
            "Length is a multiple of 8 bits."
        )

        reasons.append(
            "Successfully converted binary to text."
        )

        return reasons

    @staticmethod
    def info():

        return {
            "name": "Binary",
            "category": "Encoding",
            "reversible": True,
            "description": "8-bit Binary ASCII Encoding"
        }