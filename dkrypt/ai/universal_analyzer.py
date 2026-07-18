"""
DKRYPT Universal Analyzer
Developed by Kamesh S
"""

import sys
import time
from pathlib import Path

from dkrypt.ai.magic import magic
from dkrypt.ai.binary_analyzer import binary_analyzer
from dkrypt.ai.image_analyzer import image_analyzer
from dkrypt.ai.pdf_analyzer import pdf_analyzer
from dkrypt.ai.office_analyzer import office_analyzer
from dkrypt.ai.pcap_analyzer import pcap_analyzer
from dkrypt.ai.apk_analyzer import apk_analyzer
from dkrypt.ai.recursive_decoder import recursive_decoder

# Enrichment & Hash Engine Imports
from dkrypt.ai.ioc import IOC
from dkrypt.ai.secret import secret
from dkrypt.ai.hash import hash_engine
from dkrypt.ai.risk import risk
from dkrypt.ai.yara_engine import yara_engine


class UniversalAnalyzer:

    # Version Metadata
    ENGINE_INFO = {
        "name": "DKRYPT",
        "version": "1.0.0"
    }

    # File Type Categories
    IMAGE_TYPES = {
        "PNG Image",
        "JPEG Image",
        "GIF87a",
        "GIF89a",
        "BMP Image"
    }

    BINARY_TYPES = {
        "Windows PE Executable",
        "ELF Executable",
        "Java Class"
    }

    ARCHIVE_TYPES = {
        "ZIP Archive",
        "GZIP Archive",
        "RAR Archive",
        "7-Zip Archive"
    }

    PDF_TYPES = {
        "PDF Document"
    }

    OFFICE_TYPES = {
        "Microsoft Word Document",
        "Microsoft Excel Workbook",
        "Microsoft PowerPoint Presentation"
    }

    PCAP_TYPES = {
        "PCAP Capture",
        "PCAPNG Capture"
    }

    APK_TYPES = {
        "Android APK"
    }

    # Centralized Analyzer Dispatch Registry
    ANALYZERS = {
        **{t: ("Image Analyzer", image_analyzer) for t in IMAGE_TYPES},
        **{t: ("Binary Analyzer", binary_analyzer) for t in BINARY_TYPES},
        **{t: ("PDF Analyzer", pdf_analyzer) for t in PDF_TYPES},
        **{t: ("Office Analyzer", office_analyzer) for t in OFFICE_TYPES},
        **{t: ("PCAP Analyzer", pcap_analyzer) for t in PCAP_TYPES},
        **{t: ("APK Analyzer", apk_analyzer) for t in APK_TYPES},
    }

    @staticmethod
    def _extract_text(data) -> str:
        """
        Recursively extracts and concatenates only raw string values from 
        nested data structures, completely omitting dict keys and structural noise.
        """
        if isinstance(data, str):
            return data

        if isinstance(data, dict):
            return "\n".join(
                UniversalAnalyzer._extract_text(v)
                for v in data.values()
            )

        if isinstance(data, list):
            return "\n".join(
                UniversalAnalyzer._extract_text(v)
                for v in data
            )

        return ""

    @staticmethod
    def enrich_report(report):
        """
        Extracts IOCs and Secrets cleanly from extracted value streams.
        """
        if not isinstance(report, dict):
            return report

        text = UniversalAnalyzer._extract_text(report)
        report["ioc"] = IOC.extract(text)
        report["secrets"] = secret.extract(text)
        return report

    @staticmethod
    def build_result(file_type, analyzer_name, report):
        """
        Constructs and enriches the standardized result envelope.
        """
        enriched_report = UniversalAnalyzer.enrich_report(report)

        return {
            "engine": UniversalAnalyzer.ENGINE_INFO,
            "type": file_type,
            "analyzer": analyzer_name,
            "flag": enriched_report.get("flag") if isinstance(enriched_report, dict) else None,
            "report": enriched_report
        }

    @staticmethod
    def analyze(path):
        start_time = time.perf_counter()
        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        # 1. Read Raw Binary Data & Compute Hashes via Hash Engine
        data = file.read_bytes()
        hashes = hash_engine.calculate(data)

        # 2. Match File Magic Signature
        magic_info = magic.detect(data)
        file_type = magic_info["name"]

        # Base structure template
        response = {}

        # --------------------------
        # Standard Registered Analyzers (O(1) Dispatch)
        # --------------------------
        if file_type in UniversalAnalyzer.ANALYZERS:
            analyzer_name, analyzer = UniversalAnalyzer.ANALYZERS[file_type]
            report = analyzer.analyze(path)
            response = UniversalAnalyzer.build_result(file_type, analyzer_name, report)

        # --------------------------
        # Special Case: Archive Analyzer (Handles recursion)
        # --------------------------
        elif file_type in UniversalAnalyzer.ARCHIVE_TYPES:
            # Nested import to break import loops in recursive scenarios
            from dkrypt.ai.archive_analyzer import archive_analyzer
            
            report = archive_analyzer.analyze(path)
            response = UniversalAnalyzer.build_result(file_type, "Archive Analyzer", report)
            
            # Archive flag extraction rules bubble up the first internal file flag
            if report.get("flags"):
                response["flag"] = report["flags"][0]["flag"]

        # --------------------------
        # Fallback: Plaintext / Recursive Decoder
        # --------------------------
        else:
            try:
                print(f"[*] Debug: Magic={file_type}", file=sys.stderr)

                text = data.decode("utf-8")
                decoded = recursive_decoder.decode(text)

                report_data = {
                    "size": len(data),
                    "preview": text[:500],
                    "decoded": decoded,
                    "flag": decoded.get("flag")
                }

                response = UniversalAnalyzer.build_result(
                    "Plain Text",
                    "Text Analyzer",
                    report_data
                )

            except Exception as e:
                print(f"[ERROR] {e}", file=sys.stderr)

                report_data = {
                    "message": str(e)
                }

                response = UniversalAnalyzer.build_result(
                    file_type,
                    "Unknown",
                    report_data
                )

        # Run signature-based scans against the payload
        response["yara"] = yara_engine.analyze(path)

        # 3. Inject Forensic Hashes & Processing Performance Metrics
        response["hashes"] = hashes
        
        elapsed = time.perf_counter() - start_time
        response["analysis_time"] = round(elapsed, 3)

        # 4. Evaluate Threat and Vulnerability Risk
        response["risk"] = risk.calculate(response)

        return response


universal_analyzer = UniversalAnalyzer()