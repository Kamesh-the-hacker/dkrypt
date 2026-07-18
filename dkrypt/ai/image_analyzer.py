"""
DKRYPT Image Analyzer
Developed by Kamesh S
"""

from pathlib import Path
import hashlib

from PIL import Image, ExifTags

from dkrypt.ai.entropy import entropy
from dkrypt.ai.strings import strings
from dkrypt.ai.flags import flags
from dkrypt.plugins.lsb import lsb


class ImageAnalyzer:

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        data = file.read_bytes()
        image = Image.open(path)
        lsb_result = lsb.analyze(path)

        # ------------------------
        # File Information
        # ------------------------
        file_info = {
            "name": file.name,
            "path": str(file.resolve()),
            "extension": file.suffix,
            "size": len(data)
        }

        # ------------------------
        # Hashes
        # ------------------------
        hashes = {
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()
        }

        # ------------------------
        # Image Info
        # ------------------------
        image_info = {
            "format": image.format,
            "width": image.width,
            "height": image.height,
            "mode": image.mode
        }

        # ------------------------
        # Metadata String Aggregation
        # ------------------------
        text_data = []
        exif = {}

        # 1. Extract and map EXIF values
        try:
            raw = image.getexif()
            for tag, value in raw.items():
                name = ExifTags.TAGS.get(tag, str(tag))
                val_str = str(value)
                exif[name] = val_str
                text_data.append(val_str)
        except Exception:
            pass

        # 2. Extract PNG Text Chunks if they exist
        if hasattr(image, "info"):
            for k, v in image.info.items():
                if isinstance(v, str):
                    text_data.append(v)

        # ------------------------
        # Entropy
        # ------------------------
        entropy_info = entropy.analyze(data)

        # ------------------------
        # Raw Printable Strings (Isolated & Filtered)
        # ------------------------
        extracted = strings.extract(data)
        filtered_strings = [
            s for s in extracted
            if len(s) >= 5
            and any(c.isalpha() for c in s)
        ]

        # ------------------------
        # Flag Detection
        # ------------------------
        found_flags = flags.extract(text_data)

        # Fallback: If no flags are found in standard metadata, 
        # run scan against filtered printable strings as a secondary resort.
        if not found_flags:
            found_flags = flags.extract(filtered_strings)

        # Determine the primary top-level flag to bubble up
        flag = found_flags[0] if found_flags else None
        if lsb_result.get("status") == "Flag Found":
            flag = lsb_result["flag"]

        # ------------------------
        # Summary
        # ------------------------
        summary = {
            "strings": len(filtered_strings),
            "flags": len(found_flags)
        }

        return {
            "file": file_info,
            "hashes": hashes,
            "image": image_info,
            "entropy": entropy_info,
            "summary": summary,
            "exif": exif,
            "lsb": lsb_result,
            "flag": flag,  # Bubbled up to meet the universal_analyzer's contract
            "strings": {
                "count": len(filtered_strings),
                "items": filtered_strings[:100]
            },
            "flags": {
                "count": len(found_flags),
                "items": found_flags
            }
        }


image_analyzer = ImageAnalyzer()