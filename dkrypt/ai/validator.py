import base64
import binascii
import re
import string


class Validator:

    @staticmethod
    def detect(text: str):

        text = text.strip()

        if not text:
            return None

        # ----------------------------
        # Hashes FIRST
        # ----------------------------

        if Validator.is_md5(text):
            return "md5"

        if Validator.is_sha1(text):
            return "sha1"

        if Validator.is_sha256(text):
            return "sha256"

        # ----------------------------
        # Structured formats
        # ----------------------------

        if Validator.is_jwt(text):
            return "jwt"

        if Validator.is_binary(text):
            return "binary"

        if Validator.is_octal(text):
            return "octal"

        if Validator.is_hex(text):
            return "hex"

        if Validator.is_base64(text):
            return "base64"

        if Validator.is_base32(text):
            return "base32"

        if Validator.is_url(text):
            return "url"

        if Validator.is_html(text):
            return "html"

        if Validator.is_morse(text):
            return "morse"

        return None

    # ===================================================
    # Binary
    # ===================================================

    @staticmethod
    def is_binary(text):

        tokens = text.split()

        if not tokens:
            return False

        for token in tokens:

            if len(token) != 8:
                return False

            if any(c not in "01" for c in token):
                return False

        return True

    # ===================================================
    # Hex
    # ===================================================

    @staticmethod
    def is_hex(text):

        cleaned = (
            text.replace("0x", "")
                .replace("0X", "")
                .replace(" ", "")
                .replace("\n", "")
        )

        if len(cleaned) < 2:
            return False

        if len(cleaned) % 2 != 0:
            return False

        # Don't classify common hash lengths as generic hex
        if len(cleaned) in (32, 40, 64):
            return False

        return all(c in string.hexdigits for c in cleaned)

    # ===================================================
    # Octal
    # ===================================================

    @staticmethod
    def is_octal(text):

        tokens = text.split()

        if not tokens:
            return False

        for token in tokens:

            if not re.fullmatch(r"[0-7]{3}", token):
                return False

        return True

    # ===================================================
    # Base64
    # ===================================================

    @staticmethod
    def is_base64(text):

        if len(text) < 8:
            return False

        if len(text) % 4 != 0:
            return False

        alphabet = (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz"
            "0123456789+/="
        )

        if any(c not in alphabet for c in text):
            return False

        try:

            decoded = base64.b64decode(
                text,
                validate=True
            )

            if len(decoded) == 0:
                return False

            return True

        except (Exception, binascii.Error):

            return False

    # ===================================================
    # Base32
    # ===================================================

    @staticmethod
    def is_base32(text):

        if len(text) < 8:
            return False

        try:

            base64.b32decode(
                text,
                casefold=True
            )

            return True

        except Exception:

            return False

    # ===================================================
    # JWT
    # ===================================================

    @staticmethod
    def is_jwt(text):

        parts = text.split(".")

        if len(parts) != 3:
            return False

        return all(len(x) > 0 for x in parts)

    # ===================================================
    # URL
    # ===================================================

    @staticmethod
    def is_url(text):

        return "%" in text

    # ===================================================
    # HTML
    # ===================================================

    @staticmethod
    def is_html(text):

        return "&" in text and ";" in text

    # ===================================================
    # Morse
    # ===================================================

    @staticmethod
    def is_morse(text):

        if not text:
            return False

        return all(c in ".-/ " for c in text)

    # ===================================================
    # MD5
    # ===================================================

    @staticmethod
    def is_md5(text):

        return bool(
            re.fullmatch(
                r"[A-Fa-f0-9]{32}",
                text
            )
        )

    # ===================================================
    # SHA1
    # ===================================================

    @staticmethod
    def is_sha1(text):

        return bool(
            re.fullmatch(
                r"[A-Fa-f0-9]{40}",
                text
            )
        )

    # ===================================================
    # SHA256
    # ===================================================

    @staticmethod
    def is_sha256(text):

        return bool(
            re.fullmatch(
                r"[A-Fa-f0-9]{64}",
                text
            )
        )