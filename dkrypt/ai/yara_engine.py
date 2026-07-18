"""
DKRYPT YARA Engine
Developed by Kamesh S
"""

from pathlib import Path

# Optional YARA support
try:
    import yara
    YARA_AVAILABLE = True
except (ImportError, OSError):
    yara = None
    YARA_AVAILABLE = False


class YaraEngine:

    def __init__(self):

        self.available = YARA_AVAILABLE

        self.rule_dir = Path(__file__).parent / "rules"

        self.rules = {}

        if not self.available:
            return

        if self.rule_dir.exists():

            for rule in self.rule_dir.glob("*.yar"):

                try:
                    self.rules[rule.stem] = yara.compile(
                        filepath=str(rule)
                    )

                except Exception as e:
                    print(
                        f"[DKRYPT] Failed to load {rule.name}: {e}"
                    )

    def analyze(self, path):

        file = Path(path)

        if not file.exists():
            raise FileNotFoundError(path)

        if not self.available:

            return {
                "available": False,
                "engine": "YARA",
                "matched": 0,
                "matches": [],
                "message": (
                    "YARA is not available. "
                    "Install with:\n"
                    "pip install 'dkrypt[yara]'"
                )
            }

        matches = []

        for name, rule in self.rules.items():

            try:

                result = rule.match(str(file))

                for match in result:

                    matches.append({

                        "rule": match.rule,
                        "namespace": match.namespace,
                        "tags": list(match.tags),
                        "meta": match.meta

                    })

            except Exception:
                pass

        return {

            "available": True,
            "engine": "YARA",
            "matched": len(matches),
            "matches": matches

        }


yara_engine = YaraEngine()