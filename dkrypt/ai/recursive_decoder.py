"""
DKRYPT Recursive Decoder
Developed by Kamesh S
"""

import re

from dkrypt.ai.validator import Validator
from dkrypt.decoders.manager import DecoderManager
from dkrypt.plugins.lsb import LSBAnalyzer


class RecursiveDecoder:

    MAX_DEPTH = 10

    # Renamed 'p' to KNOWN_PATTERNS for clarity and scope safety
    KNOWN_PATTERNS = [
        r"flag\{[^{}\n]{1,200}\}",
        r"HTB\{[^{}\n]{1,200}\}",
        r"THM\{[^{}\n]{1,200}\}",
        r"picoCTF\{[^{}\n]{1,200}\}",
    ]

    GENERIC = re.compile(
        r"\b([A-Za-z]{3,32})\{([^{}\n]{3,200})\}"
    )

    @staticmethod
    def find_flag(text):
        # First: known CTF formats (now fully scoped to the class variable)
        for pattern in RecursiveDecoder.KNOWN_PATTERNS:

            m = re.search(pattern, text, re.IGNORECASE)

            if m:
                return m.group()

        # Second: generic with validation
        for m in RecursiveDecoder.GENERIC.finditer(text):

            prefix = m.group(1)
            content = m.group(2)

            if len(prefix) < 3:
                continue

            if len(content) < 3:
                continue

            candidate = m.group()

            if LSBAnalyzer.looks_like_flag(candidate):

                ratio = sum(
                    c.isalnum() or c in "_-"
                    for c in content
                ) / len(content)

                # Reject low-quality matches
                if ratio >= 0.95:
                    return candidate

        return None

    @staticmethod
    def decode(text):

        report = {
            "success": False,
            "layers": [],
            "final": text,
            "flag": None
        }

        current = text
        visited = set()

        for depth in range(
            RecursiveDecoder.MAX_DEPTH
        ):

            # Prevent infinite loops
            if current in visited:
                break

            visited.add(current)

            # Stop if flag already present
            flag = RecursiveDecoder.find_flag(current)

            if flag:

                report["success"] = True
                report["flag"] = flag
                report["final"] = current
                return report

            # Detect encoding
            algorithm = Validator.detect(current)

            if algorithm is None:
                break

            decoder = DecoderManager.get(
                algorithm
            )

            if decoder is None:
                break

            if not decoder.can_decode(current):
                break

            try:

                decoded = decoder.decode(current)

            except Exception:

                break

            report["layers"].append({
                "depth": depth + 1,
                "algorithm": algorithm,
                "input": current,
                "output": decoded
            })

            current = decoded

        # Final check
        flag = RecursiveDecoder.find_flag(current)

        if flag:

            report["success"] = True
            report["flag"] = flag

        report["final"] = current

        return report


recursive_decoder = RecursiveDecoder()