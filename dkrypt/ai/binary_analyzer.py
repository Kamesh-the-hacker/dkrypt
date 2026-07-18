"""
DKRYPT Binary Analyzer
Developed by Kamesh S
"""

from pathlib import Path
import hashlib

from dkrypt.ai.magic import magic
from dkrypt.ai.entropy import entropy
from dkrypt.ai.strings import strings
from dkrypt.ai.indicators import indicators
from dkrypt.ai.flags import flags
from dkrypt.ai.decoded_flag_analyzer import decoded_flags


class BinaryAnalyzer:

    @staticmethod
    def analyze(path: str):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        data = file.read_bytes()

        # ------------------------------------
        # File Information
        # ------------------------------------

        file_info = {
            "name": file.name,
            "path": str(file.resolve()),
            "extension": file.suffix.lower(),
            "size": len(data)
        }

        # ------------------------------------
        # Hashes
        # ------------------------------------

        hashes = {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()
        }

        # ------------------------------------
        # Magic
        # ------------------------------------

        magic_info = magic.detect(data)

        # ------------------------------------
        # Entropy
        # ------------------------------------

        entropy_info = entropy.analyze(data)

        # ------------------------------------
        # Strings
        # ------------------------------------

        extracted_strings = strings.extract(data)

        # ------------------------------------
        # Indicators
        # ------------------------------------

        indicator_info = indicators.extract(
            extracted_strings
        )

        # ------------------------------------
        # Plain Flags
        # ------------------------------------

        raw_flags = flags.extract(
            extracted_strings
        )

        # ------------------------------------
        # Decoded Flags
        # ------------------------------------

        decoded_results = decoded_flags.analyze(
            extracted_strings
        )

        decoded_flag_list = []

        for result in decoded_results:

            decoded_flag_list.extend(
                result["flags"]
            )

        decoded_flag_list = sorted(
            list(set(decoded_flag_list))
        )

        # ------------------------------------
        # Merge Flags
        # ------------------------------------

        all_flags = sorted(
            list(
                set(raw_flags + decoded_flag_list)
            )
        )

        # ------------------------------------
        # Summary
        # ------------------------------------

        summary = {

            "strings_found":
                len(extracted_strings),

            "urls_found":
                len(indicator_info["urls"]),

            "emails_found":
                len(indicator_info["emails"]),

            "ipv4_found":
                len(indicator_info["ipv4"]),

            "domains_found":
                len(indicator_info["domains"]),

            "flags_found":
                len(all_flags)
        }

        # ------------------------------------
        # Final Report
        # ------------------------------------

        return {

            "file": file_info,

            "hashes": hashes,

            "magic": magic_info,

            "entropy": entropy_info,

            "summary": summary,

            "strings": {

                "count": len(extracted_strings),

                "items": extracted_strings[:100]

            },

            "indicators": indicator_info,

            "flags": {

                "count": len(all_flags),

                "items": all_flags

            },

            "decoded_analysis": decoded_results

        }


binary_analyzer = BinaryAnalyzer()