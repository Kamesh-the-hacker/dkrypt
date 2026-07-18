"""
DKRYPT Terminal Report
Developed by Kamesh S
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


class TerminalReport:

    @staticmethod
    def show(report):

        console.print()

        console.print(
            Panel.fit(
                "[bold cyan]DKRYPT ANALYSIS REPORT[/bold cyan]",
                border_style="cyan"
            )
        )

        # ---------------- File ----------------

        file_table = Table(title="File Information")

        file_table.add_column("Field", style="cyan")
        file_table.add_column("Value", style="green")

        file_table.add_row(
            "File",
            report["file"]
        )

        file_table.add_row(
            "Type",
            report["type"]
        )

        file_table.add_row(
            "Size",
            f'{report["size"]} bytes'
        )

        console.print(file_table)

        analysis = report["analysis"]

        detection = analysis["detection"]

        # ---------------- Detection ----------------

        detect_table = Table(title="Detection")

        detect_table.add_column("Field", style="cyan")
        detect_table.add_column("Value", style="green")

        detect_table.add_row(
            "Algorithm",
            detection["algorithm"].upper()
        )

        detect_table.add_row(
            "Confidence",
            f'{detection["confidence"]:.2f}%'
        )

        detect_table.add_row(
            "Source",
            detection["source"]
        )

        console.print(detect_table)

        # ---------------- Decoded ----------------

        decoded = analysis["decoded"]

        if decoded["success"]:

            console.print(
                Panel(
                    decoded["output"],
                    title="Decoded Output",
                    border_style="green"
                )
            )

        # ---------------- Plaintext ----------------

        plain = analysis["plaintext"]

        plain_table = Table(title="Plaintext Analysis")

        plain_table.add_column("Metric")
        plain_table.add_column("Value")

        for key, value in plain.items():

            plain_table.add_row(
                key.replace("_", " ").title(),
                str(value)
            )

        console.print(plain_table)

        # ---------------- Explanation ----------------

        console.print(
            Panel.fit(
                "\n".join(
                    f"✓ {x}"
                    for x in analysis["explanation"]
                ),
                title="Explanation",
                border_style="yellow"
            )
        )

        # ---------------- Suggestion ----------------

        suggestion = analysis["suggestion"]

        console.print(
            Panel(
                f"[bold]{suggestion['title']}[/bold]\n\n"
                f"{suggestion['message']}\n\n"
                f"[cyan]Next Step:[/cyan] "
                f"{suggestion['next_step']}",
                title="Suggestion",
                border_style="blue"
            )
        )

        # ---------------- Risk ----------------

        risk = analysis["risk"]

        risk_table = Table(title="Risk Assessment")

        risk_table.add_column("Field")
        risk_table.add_column("Value")

        risk_table.add_row(
            "Level",
            risk["level"]
        )

        risk_table.add_row(
            "Score",
            str(risk["score"])
        )

        risk_table.add_row(
            "Description",
            risk["message"]
        )

        risk_table.add_row(
            "Recommendation",
            risk["recommendation"]
        )

        console.print(risk_table)