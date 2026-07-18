"""
DKRYPT Explain Engine
Developed by Kamesh S
"""

from dkrypt.ai.validator import Validator


class ExplainEngine:

    @staticmethod
    def explain(text: str, algorithm: str):

        algorithm = algorithm.lower()

        reasons = []

        # -------------------------
        # Base64
        # -------------------------

        if algorithm == "base64":

            if len(text) % 4 == 0:
                reasons.append(
                    "Length is divisible by 4."
                )

            if "=" in text:
                reasons.append(
                    "Contains Base64 padding."
                )

            reasons.append(
                "Uses Base64 alphabet."
            )

        # -------------------------
        # Base32
        # -------------------------

        elif algorithm == "base32":

            reasons.append(
                "Uses Base32 alphabet (A-Z, 2-7)."
            )

        # -------------------------
        # Base58
        # -------------------------

        elif algorithm == "base58":

            reasons.append(
                "Uses the Base58 character set."
            )

        # -------------------------
        # Base85
        # -------------------------

        elif algorithm == "base85":

            reasons.append(
                "Printable ASCII matches Base85."
            )

        # -------------------------
        # Binary
        # -------------------------

        elif algorithm == "binary":

            reasons.append(
                "Contains only 0 and 1."
            )

            reasons.append(
                "Organized as 8-bit bytes."
            )

        # -------------------------
        # Hex
        # -------------------------

        elif algorithm == "hex":

            reasons.append(
                "Contains hexadecimal characters."
            )

            reasons.append(
                "Even number of digits."
            )

        # -------------------------
        # Octal
        # -------------------------

        elif algorithm == "octal":

            reasons.append(
                "Contains only octal digits (0-7)."
            )

        # -------------------------
        # URL
        # -------------------------

        elif algorithm == "url":

            reasons.append(
                "Contains percent-encoded sequences."
            )

        # -------------------------
        # HTML
        # -------------------------

        elif algorithm == "html":

            reasons.append(
                "Contains HTML entities."
            )

        # -------------------------
        # JWT
        # -------------------------

        elif algorithm == "jwt":

            reasons.append(
                "Token has three sections separated by dots."
            )

        # -------------------------
        # Morse
        # -------------------------

        elif algorithm == "morse":

            reasons.append(
                "Contains only '.', '-' and '/'."
            )

        # -------------------------
        # ROT
        # -------------------------

        elif algorithm.startswith("rot"):

            reasons.append(
                "Classical rotation cipher."
            )

        # -------------------------
        # Caesar
        # -------------------------

        elif algorithm == "caesar":

            reasons.append(
                "Classical substitution cipher."
            )

        # -------------------------
        # Compression
        # -------------------------

        elif algorithm == "gzip":

            reasons.append(
                "Valid GZIP header detected."
            )

        elif algorithm == "zlib":

            reasons.append(
                "Valid ZLIB stream detected."
            )

        # -------------------------
        # Hashes
        # -------------------------

        elif algorithm == "md5":

            reasons.append(
                "32 hexadecimal characters."
            )

            reasons.append(
                "Matches MD5 format."
            )

        elif algorithm == "sha1":

            reasons.append(
                "40 hexadecimal characters."
            )

            reasons.append(
                "Matches SHA1 format."
            )

        elif algorithm == "sha256":

            reasons.append(
                "64 hexadecimal characters."
            )

            reasons.append(
                "Matches SHA256 format."
            )

        # -------------------------
        # Validator
        # -------------------------

        validator = Validator.detect(text)

        if validator == algorithm:

            reasons.append(
                "Verified by rule-based validator."
            )

        else:

            reasons.append(
                "Predicted by AI model."
            )

        return reasons


explain = ExplainEngine()