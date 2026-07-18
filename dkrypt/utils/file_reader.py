"""
DKRYPT File Reader
Developed by Kamesh S
"""

from pathlib import Path


class FileReader:

    @staticmethod
    def read(path: str):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        data = file.read_bytes()

        return {
            "name": file.name,
            "path": str(file.resolve()),
            "size": len(data),
            "extension": file.suffix.lower(),
            "bytes": data
        }

    @staticmethod
    def read_text(path: str):

        return Path(path).read_text(
            encoding="utf-8",
            errors="replace"
        )

    @staticmethod
    def read_binary(path: str):

        return Path(path).read_bytes()


reader = FileReader()