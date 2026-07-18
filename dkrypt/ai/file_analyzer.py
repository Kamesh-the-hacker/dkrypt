"""
DKRYPT File Analyzer
Developed by Kamesh S
"""

from dkrypt.utils.file_reader import reader
from dkrypt.ai.file_detector import file_detector
from dkrypt.ai.report_engine import report_engine


class FileAnalyzer:

    @staticmethod
    def analyze(path: str):

        info = reader.read(path)

        file_type = file_detector.detect(path)

        report = {
            "file": info["name"],
            "type": file_type,
            "size": info["size"]
        }

        # Analyze text-based files
        if file_type in [
            "Text",
            "JSON",
            "XML",
            "CSV"
        ]:

            text = info["bytes"].decode(
                "utf-8",
                errors="replace"
            )

            report["analysis"] = report_engine.analyze(
                text
            )

        else:

            report["analysis"] = {
                "message":
                    "Binary analysis not implemented yet."
            }

        return report


file_analyzer = FileAnalyzer()