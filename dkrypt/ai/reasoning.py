import string


class Reasoning:

    @staticmethod
    def explain(text: str, prediction: str):

        prediction = prediction.lower()

        reasons = []

        if prediction == "base64":

            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="

            if all(c in alphabet for c in text):
                reasons.append("Uses only valid Base64 characters.")

            if len(text) % 4 == 0:
                reasons.append("Length is divisible by 4.")

            if text.endswith("="):
                reasons.append("Contains Base64 padding.")

        elif prediction == "base32":

            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="

            if all(c.upper() in alphabet for c in text):
                reasons.append("Matches Base32 alphabet.")

        elif prediction == "base58":

            alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

            if all(c in alphabet for c in text):
                reasons.append("Matches Base58 alphabet.")

        elif prediction == "base85":

            reasons.append("Uses printable ASCII characters.")
            reasons.append("Looks similar to Base85 encoding.")

        elif prediction == "hex":

            if all(c in string.hexdigits for c in text):
                reasons.append("Contains only hexadecimal characters.")

            if len(text) % 2 == 0:
                reasons.append("Even number of hexadecimal digits.")

        elif prediction == "binary":

            if all(c in "01 " for c in text):
                reasons.append("Contains only binary digits.")

        elif prediction == "octal":

            if all(c in "01234567 " for c in text):
                reasons.append("Contains only octal digits.")

        elif prediction == "jwt":

            if text.count(".") == 2:
                reasons.append("Three JWT sections detected.")

        elif prediction == "url":

            if "%" in text:
                reasons.append("Contains URL escape sequences.")

        elif prediction == "html":

            if "&" in text and ";" in text:
                reasons.append("Contains HTML entities.")

        elif prediction == "gzip":

            reasons.append("Looks like compressed GZIP data.")

        elif prediction == "zlib":

            reasons.append("Looks like compressed ZLIB data.")

        elif prediction == "md5":

            if len(text) == 32:
                reasons.append("32 hexadecimal characters.")

        elif prediction == "sha1":

            if len(text) == 40:
                reasons.append("40 hexadecimal characters.")

        elif prediction == "sha256":

            if len(text) == 64:
                reasons.append("64 hexadecimal characters.")

        elif prediction.startswith("rot"):

            reasons.append("Alphabet shifted using a Caesar/ROT cipher.")

        elif prediction == "morse":

            if all(c in ".-/ " for c in text):
                reasons.append("Contains only Morse symbols.")

        elif prediction == "plaintext":

            reasons.append("Readable text detected.")

        else:

            reasons.append("No additional reasoning available.")

        return reasons