"""
DKRYPT Office Analyzer
Developed by Kamesh S
"""

import re
from pathlib import Path

from dkrypt.ai.office import office
from dkrypt.ai.flags import flags


class OfficeAnalyzer:

    URL_PATTERN = re.compile(
        r"https?://[^\s<>\"]+",
        re.IGNORECASE
    )

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        suffix = file.suffix.lower()

        # Direct verification of file extension support before processing
        if suffix not in {".docx", ".xlsx", ".pptx"}:
            return {
                "summary": {
                    "status": "Unsupported Office File"
                }
            }

        # Delegate raw parsing and extraction steps to the office utility layer
        text = office.extract_text(path)
        metadata = office.metadata(path)
        pages = office.page_count(path)

        # Locate and structure indicators
        urls = sorted(
            set(
                OfficeAnalyzer.URL_PATTERN.findall(text)
            )
        )

        found_flags = flags.extract([text])

        # Formulate standardized report
        report = {
            "file": file.name,
            "type": suffix,
            "pages": pages,
            "metadata": metadata,

            "text": {
                "characters": len(text),
                "preview": text[:500]
            },

            "urls": {
                "count": len(urls),
                "items": urls
            },

            "flags": {
                "count": len(found_flags),
                "items": found_flags
            },

            "summary": {
                "status": "Flag Found" if found_flags else "No Flag Found"
            }
        }

        # Bubble up the primary flag if recovered
        report["flag"] = found_flags[0] if found_flags else None

        return report


office_analyzer = OfficeAnalyzer()