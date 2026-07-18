"""
DKRYPT PDF Analyzer
Developed by Kamesh S
"""

import re
import hashlib
from pathlib import Path

from pypdf import PdfReader

from dkrypt.ai.flags import flags


class PDFAnalyzer:

    URL_PATTERN = re.compile(
        r"https?://[^\s<>\"]+",
        re.IGNORECASE
    )

    SUSPICIOUS = [
        "/JavaScript",
        "/JS",
        "/OpenAction",
        "/Launch",
        "/EmbeddedFile",
        "/RichMedia",
        "/AA"
    ]

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        # Read bytes once for hashes, size, and scanning raw bytes
        raw = file.read_bytes()

        # Fix 3 & 4: Hashes & File Information
        hashes = {
            "md5": hashlib.md5(raw).hexdigest(),
            "sha1": hashlib.sha1(raw).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest()
        }

        file_info = {
            "name": file.name,
            "size": len(raw)
        }

        # Fix 1: Wrap PdfReader to handle malformed PDFs gracefully
        try:
            reader = PdfReader(path)
        except Exception as e:
            return {
                "file": file_info,
                "hashes": hashes,
                "flag": None,
                "summary": {
                    "status": "Invalid PDF"
                },
                "error": str(e)
            }

        # Fix 2: Detect and attempt decryption on encrypted files
        encrypted = reader.is_encrypted
        if encrypted:
            try:
                reader.decrypt("")
            except Exception:
                pass

        # Metadata & Text Extraction
        metadata_raw = reader.metadata or {}
        metadata = {
            "title": metadata_raw.get("/Title"),
            "author": metadata_raw.get("/Author"),
            "subject": metadata_raw.get("/Subject"),
            "creator": metadata_raw.get("/Creator"),
            "producer": metadata_raw.get("/Producer"),
            "creation_date": metadata_raw.get("/CreationDate"),
            "modification_date": metadata_raw.get("/ModDate")
        }

        text = ""
        for page in reader.pages:
            try:
                extracted = page.extract_text()
                if extracted:
                    text += extracted + "\n"
            except Exception:
                pass

        urls = sorted(
            set(
                PDFAnalyzer.URL_PATTERN.findall(text)
            )
        )

        # Scan for Suspicious Indicators
        suspicious = []
        for item in PDFAnalyzer.SUSPICIOUS:
            if item.encode() in raw:
                suspicious.append(item)

        embedded_files = raw.count(b"/EmbeddedFile")
        has_js = "/JavaScript" in suspicious or "/JS" in suspicious

        # Flag Extraction
        found_flags = flags.extract([text])

        # Fix 6: Calculate Security/Analysis Confidence Score
        confidence = 0
        if found_flags:
            confidence = 100
        elif suspicious:
            confidence = 70
        elif urls:
            confidence = 30

        # Construct Unified Report Structure
        report = {
            "file": file_info,
            "hashes": hashes,
            "pages": len(reader.pages),
            "encrypted": encrypted,
            "metadata": metadata,

            "text": {
                "characters": len(text),
                "preview": text[:500]
            },

            "urls": {
                "count": len(urls),
                "items": urls
            },

            "javascript": has_js,
            "embedded_files": embedded_files,
            "suspicious": suspicious,
            "confidence": confidence,

            "flags": {
                "count": len(found_flags),
                "items": found_flags
            }
        }

        # Fix 5: Strengthened Summary
        report["summary"] = {
            "status": "Flag Found" if found_flags else "No Flag Found",
            "pages": len(reader.pages),
            "urls": len(urls),
            "embedded_files": embedded_files,
            "javascript": has_js
        }

        # Primary Flag Bubbling Contract
        report["flag"] = found_flags[0] if found_flags else None

        return report


pdf_analyzer = PDFAnalyzer()