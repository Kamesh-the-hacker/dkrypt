"""
DKRYPT Decoded Flag Analyzer
Developed by Kamesh S
"""

import base64
import binascii

from dkrypt.ai.validator import Validator
from dkrypt.decoders.manager import DecoderManager
from dkrypt.ai.flags import flags


class DecodedFlagAnalyzer:

    @staticmethod
    def analyze(strings):

        results = []

        seen = set()

        for text in strings:

            text = text.strip()

            if not text:
                continue

            algorithm = Validator.detect(text)

            if algorithm is None:
                continue

            # Skip hashes
            if algorithm in (
                "md5",
                "sha1",
                "sha256"
            ):
                continue

            try:

                success, decoded = DecoderManager.decode(
                    algorithm,
                    text
                )

            except Exception:
                continue

            if not success:
                continue

            if decoded == text:
                continue

            found = flags.extract([decoded])

            results.append({

                "original": text,

                "algorithm": algorithm,

                "decoded": decoded,

                "flags": found

            })

            seen.add(text)

            # --------------------------------------------------
            # Try one more layer
            # --------------------------------------------------

            second_algorithm = Validator.detect(decoded)

            if second_algorithm is None:
                continue

            if second_algorithm in (
                "md5",
                "sha1",
                "sha256"
            ):
                continue

            try:

                success2, decoded2 = DecoderManager.decode(
                    second_algorithm,
                    decoded
                )

            except Exception:
                continue

            if not success2:
                continue

            if decoded2 == decoded:
                continue

            found2 = flags.extract([decoded2])

            results.append({

                "original": decoded,

                "algorithm": second_algorithm,

                "decoded": decoded2,

                "flags": found2

            })

        return results


decoded_flags = DecodedFlagAnalyzer()