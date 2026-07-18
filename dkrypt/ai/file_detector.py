"""
DKRYPT File Detector
Developed by Kamesh S
"""

from pathlib import Path


class FileDetector:

    TYPES = {

        ".txt": "Text",
        ".json": "JSON",
        ".xml": "XML",
        ".csv": "CSV",

        ".zip": "ZIP",
        ".gz": "GZIP",

        ".png": "PNG",
        ".jpg": "JPEG",
        ".jpeg": "JPEG",
        ".gif": "GIF",

        ".pdf": "PDF",
        ".docx": "DOCX",

        ".pcap": "PCAP",
        ".bin": "Binary",

        ".apk": "APK"
    }

    @staticmethod
    def detect(path: str):

        ext = Path(path).suffix.lower()

        return FileDetector.TYPES.get(
            ext,
            "Unknown"
        )


file_detector = FileDetector()