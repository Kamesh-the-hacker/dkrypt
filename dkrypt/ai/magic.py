"""
DKRYPT Magic Number Detector
Developed by Kamesh S
"""


class MagicDetector:

    SIGNATURES = [

        {
            "name": "PNG Image",
            "extension": ".png",
            "signature": bytes.fromhex(
                "89504E470D0A1A0A"
            )
        },

        {
            "name": "JPEG Image",
            "extension": ".jpg",
            "signature": bytes.fromhex(
                "FFD8FF"
            )
        },

        {
            "name": "GIF87a",
            "extension": ".gif",
            "signature": b"GIF87a"
        },

        {
            "name": "GIF89a",
            "extension": ".gif",
            "signature": b"GIF89a"
        },

        {
            "name": "PDF Document",
            "extension": ".pdf",
            "signature": b"%PDF"
        },

        {
            "name": "ZIP Archive",
            "extension": ".zip",
            "signature": bytes.fromhex(
                "504B0304"
            )
        },

        {
            "name": "GZIP Archive",
            "extension": ".gz",
            "signature": bytes.fromhex(
                "1F8B08"
            )
        },

        {
            "name": "RAR Archive",
            "extension": ".rar",
            "signature": bytes.fromhex(
                "526172211A0700"
            )
        },

        {
            "name": "7-Zip Archive",
            "extension": ".7z",
            "signature": bytes.fromhex(
                "377ABCAF271C"
            )
        },

        {
            "name": "Windows PE Executable",
            "extension": ".exe",
            "signature": b"MZ"
        },

        {
            "name": "ELF Executable",
            "extension": ".elf",
            "signature": bytes.fromhex(
                "7F454C46"
            )
        },

        {
            "name": "Java Class",
            "extension": ".class",
            "signature": bytes.fromhex(
                "CAFEBABE"
            )
        },

        {
            "name": "SQLite Database",
            "extension": ".sqlite",
            "signature": b"SQLite format 3"
        },

        {
            "name": "BMP Image",
            "extension": ".bmp",
            "signature": b"BM"
        },

        {
            "name": "RIFF Container",
            "extension": ".riff",
            "signature": b"RIFF"
        },

        {
            "name": "MP3 Audio",
            "extension": ".mp3",
            "signature": b"ID3"
        }
    ]

    @staticmethod
    def detect(data: bytes):

        for item in MagicDetector.SIGNATURES:

            if data.startswith(item["signature"]):

                return {
                    "detected": True,
                    "name": item["name"],
                    "extension": item["extension"],
                    "signature": item["signature"].hex().upper()
                }

        return {
            "detected": False,
            "name": "Unknown",
            "extension": "",
            "signature": ""
        }

    @staticmethod
    def detect_file(path: str):

        with open(path, "rb") as f:

            data = f.read(64)

        return MagicDetector.detect(data)


magic = MagicDetector()