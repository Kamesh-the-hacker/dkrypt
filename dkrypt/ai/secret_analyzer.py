"""
DKRYPT Secret Analyzer
Developed by Kamesh S
"""

from pathlib import Path

from dkrypt.ai.secret import secret


class SecretAnalyzer:

    @staticmethod
    def analyze(path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        try:
            text = file.read_text(errors="ignore")
        except Exception:
            text = file.read_bytes().decode(errors="ignore")

        results = secret.extract(text)

        total = sum(
            item["count"]
            for item in results.values()
        )

        return {

            "file": file.name,

            "secrets": results,

            "summary": {

                "total": total,

                "status":
                    "Secrets Found"
                    if total
                    else "No Secrets Found"

            }

        }


secret_analyzer = SecretAnalyzer()