"""
DKRYPT String Extractor
Developed by Kamesh S
"""

import string


class StringExtractor:

    @staticmethod
    def extract(data: bytes, min_length: int = 4):

        results = []

        current = []

        for byte in data:

            char = chr(byte)

            if char in string.printable and char not in "\r\n\t\x0b\x0c":

                current.append(char)

            else:

                if len(current) >= min_length:

                    results.append(
                        "".join(current)
                    )

                current = []

        if len(current) >= min_length:

            results.append(
                "".join(current)
            )

        return results

    @staticmethod
    def analyze(data: bytes):

        strings = StringExtractor.extract(data)

        return {
            "count": len(strings),
            "strings": strings
        }


strings = StringExtractor()