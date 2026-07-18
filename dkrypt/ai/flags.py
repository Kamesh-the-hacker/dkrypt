"""
DKRYPT Flag Extractor
Developed by Kamesh S
"""

import re


class FlagExtractor:

    PATTERNS = [
        # Generic
        r"flag\{[^{}\n]{1,200}\}",
        r"FLAG\{[^{}\n]{1,200}\}",

        # picoCTF
        r"picoCTF\{[^{}\n]{1,200}\}",

        # Hack The Box
        r"HTB\{[^{}\n]{1,200}\}",

        # TryHackMe
        r"THM\{[^{}\n]{1,200}\}",

        # Generic CTF
        r"ctf\{[^{}\n]{1,200}\}",
        r"CTF\{[^{}\n]{1,200}\}",

        # Cyber Apocalypse
        r"CHTB\{[^{}\n]{1,200}\}",

        # HeroCTF
        r"Hero\{[^{}\n]{1,200}\}",

        # ImaginaryCTF
        r"ictf\{[^{}\n]{1,200}\}",

        # CrewCTF
        r"crew\{[^{}\n]{1,200}\}",

        # LA CTF
        r"lactf\{[^{}\n]{1,200}\}",

        # DiceCTF
        r"dice\{[^{}\n]{1,200}\}",

        # Custom - Replaced to strictly require 3-32 letters and cleaner content characters
        r"\b[A-Za-z]{3,32}\{[A-Za-z0-9_\-]{5,200}\}"
    ]

    @staticmethod
    def extract(strings):

        found = set()

        for text in strings:

            for pattern in FlagExtractor.PATTERNS:

                matches = re.findall(
                    pattern,
                    text,
                    re.IGNORECASE
                )

                for match in matches:

                    prefix, _, content = match.partition("{")
                    content = content.rstrip("}")

                    # Reject invalid prefixes
                    if len(prefix) < 3 or not prefix.isalpha():
                        continue

                    # Reject very short content
                    if len(content) < 5:
                        continue

                    # Reject mostly non-alphanumeric content
                    ratio = sum(c.isalnum() or c in "_-" for c in content) / len(content)
                    if ratio < 0.95:
                        continue

                    found.add(match)

        return sorted(found)

    @staticmethod
    def count(strings):

        return len(
            FlagExtractor.extract(strings)
        )


flags = FlagExtractor()