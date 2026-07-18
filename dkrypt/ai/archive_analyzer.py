"""
DKRYPT Archive Analyzer
Developed by Kamesh S
"""

from pathlib import Path
import tempfile
import shutil
import zipfile
import tarfile

from dkrypt.ai.universal_analyzer import universal_analyzer
from dkrypt.ai.recursive_decoder import recursive_decoder


class ArchiveAnalyzer:

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        # 1. Updated report structure to track multiple flags
        report = {
            "archive": file.name,
            "type": file.suffix.lower(),
            "files": [],
            "flags": [],
            "status": "No Flag Found"
        }

        temp = tempfile.mkdtemp()

        try:

            # --------------------------
            # ZIP
            # --------------------------

            if zipfile.is_zipfile(path):

                with zipfile.ZipFile(path) as z:

                    z.extractall(temp)

            # --------------------------
            # TAR
            # --------------------------

            elif tarfile.is_tarfile(path):

                with tarfile.open(path) as t:

                    t.extractall(temp)

            else:

                report["status"] = "Unsupported Archive"

                return report

            # --------------------------
            # Scan extracted files
            # --------------------------

            for extracted in Path(temp).rglob("*"):

                if not extracted.is_file():
                    continue

                analysis = universal_analyzer.analyze(
                    str(extracted)
                )

                # Detailed debug logging to track flag extraction origins
                print("\n==============================")
                print("File:", extracted.name)
                print("Analyzer:", analysis.get("analyzer"))
                print("Top-level flag:", analysis.get("flag"))
                if isinstance(analysis.get("report"), dict):
                    report_data = analysis["report"]
                    print("Report flag:", report_data.get("flag"))
                    if "flags" in report_data:
                        print("Report flags:", report_data["flags"])
                print("==============================")

                # Safe deep-copy alternative to strip noisy "strings" items list
                analysis_copy = dict(analysis)
                if isinstance(analysis_copy.get("report"), dict):
                    analysis_copy["report"] = dict(analysis_copy["report"])
                    analysis_copy["report"].pop("strings", None)

                report["files"].append({
                    "name": extracted.name,
                    "analysis": analysis_copy
                })

                # 2. Collect flags reported by the analyzer
                if isinstance(analysis, dict):
                    flag = analysis.get("flag")
                    if flag:
                        report["flags"].append({
                            "file": extracted.name,
                            "flag": flag
                        })

                # --------------------------
                # Try recursive decode
                # --------------------------

                try:

                    text = extracted.read_text(
                        errors="ignore"
                    )

                    # 3. Process recursive decoder results without early return
                    decoded = recursive_decoder.decode(text)

                    # Debug logging for recursive decoder flag discovery
                    print("Recursive decoder flag:", decoded.get("flag"))

                    if decoded.get("flag"):
                        report["flags"].append({
                            "file": extracted.name,
                            "flag": decoded["flag"]
                        })

                except Exception:

                    pass

        finally:

            shutil.rmtree(
                temp,
                ignore_errors=True
            )

        # 4. Set final status based on whether any flags were found
        if report["flags"]:
            report["status"] = "Flags Found"
        else:
            report["status"] = "No Flag Found"

        return report


archive_analyzer = ArchiveAnalyzer()