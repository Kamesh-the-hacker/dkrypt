"""
DKRYPT Advanced LSB Analyzer
Developed by Kamesh S
"""

import re
from PIL import Image


class LSBAnalyzer:

    CTF_MODE = True

    # Initialized with default CTF patterns
    FLAG_PATTERNS = [
        r"flag\{[^{}\n]{3,200}\}",
        r"HTB\{[^{}\n]{3,200}\}",
        r"THM\{[^{}\n]{3,200}\}",
        r"picoCTF\{[^{}\n]{3,200}\}",
        r"\b[A-Za-z]{3,32}\{[A-Za-z0-9_-]{5,200}\}"
    ]

    @staticmethod
    def set_flag_prefix(prefix):
        """Dynamically set the flag matching pattern based on a custom prefix."""
        LSBAnalyzer.FLAG_PATTERNS = [
            rf"{re.escape(prefix)}\{{[^{{}}\n]{{3,200}}\}}"
        ]

    @staticmethod
    def bits_to_text(bits):
        chars = []
        for i in range(0, len(bits), 8):
            byte = bits[i:i + 8]
            if len(byte) < 8:
                break
            chars.append(chr(int(byte, 2)))
        return "".join(chars)

    @staticmethod
    def printable(text):
        return "".join(
            c
            for c in text
            if 32 <= ord(c) <= 126
            or c in "\n\r\t"
        )

    @staticmethod
    def looks_like_flag(flag):
        if "{" not in flag or "}" not in flag:
            return False

        if any(x in flag for x in "\r\n\t "):
            return False

        prefix = flag.split("{", 1)[0]
        content = flag.split("{", 1)[1].rstrip("}")

        if not prefix.isalpha():
            return False

        if len(prefix) < 3 or len(prefix) > 32:
            return False

        if len(content) < 5 or len(content) > 200:
            return False

        allowed = sum(
            c.isalnum() or c in "_-"
            for c in content
        )

        ratio = allowed / max(len(content), 1)

        if ratio < 0.95:
            return False

        if len(set(content)) < 3:
            return False

        return True

    @staticmethod
    def find_flags(text):
        found = []
        for pattern in LSBAnalyzer.FLAG_PATTERNS:
            matches = re.findall(
                pattern,
                text,
                re.IGNORECASE
            )
            for flag in matches:
                if LSBAnalyzer.looks_like_flag(flag):
                    found.append(flag)
        return sorted(set(found))

    @staticmethod
    def extract_channel(img, channel, bit):
        bits = ""
        index = {
            "R": 0,
            "G": 1,
            "B": 2,
            "A": 3
        }[channel]

        for pixel in img.getdata():
            value = pixel[index]
            bits += str((value >> bit) & 1)
        return bits

    @staticmethod
    def extract_rgb(img, bit):
        bits = ""
        for pixel in img.getdata():
            bits += str((pixel[0] >> bit) & 1)
            bits += str((pixel[1] >> bit) & 1)
            bits += str((pixel[2] >> bit) & 1)
        return bits

    @staticmethod
    def analyze(path):
        image = Image.open(path).convert("RGBA")

        modes = [
            ("RGB_LSB", LSBAnalyzer.extract_rgb(image, 0)),
            ("RED_LSB", LSBAnalyzer.extract_channel(image, "R", 0)),
            ("GREEN_LSB", LSBAnalyzer.extract_channel(image, "G", 0)),
            ("BLUE_LSB", LSBAnalyzer.extract_channel(image, "B", 0)),
            ("ALPHA_LSB", LSBAnalyzer.extract_channel(image, "A", 0)),
            ("RGB_BIT1", LSBAnalyzer.extract_rgb(image, 1)),
            ("RGB_BIT2", LSBAnalyzer.extract_rgb(image, 2)),
            ("RGB_BIT3", LSBAnalyzer.extract_rgb(image, 3))
        ]

        for name, bits in modes:
            for offset in range(8):
                text = LSBAnalyzer.bits_to_text(bits[offset:])
                printable = LSBAnalyzer.printable(text)

                # Lower bounds check to capture shorter offset flags safely
                if len(printable) < 10:
                    continue

                readable = sum(c.isalnum() or c in " _-{}" for c in printable) / len(printable)
                if readable < 0.60:
                    continue

                flags = LSBAnalyzer.find_flags(printable)

                if flags:
                    return {
                        "status": "Flag Found",
                        "method": f"{name} (offset {offset})",
                        "flag": flags[0]
                    }

        return {
            "status": "No Flag Found"
        }


lsb = LSBAnalyzer()