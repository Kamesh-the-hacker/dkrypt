from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from dkrypt.models.predictor import predictor
from dkrypt.ai.reasoning import Reasoning
from dkrypt.decoders.manager import DecoderManager

console = Console()


class Analyzer:

    def analyze(self, text: str):

        try:

            result = predictor.predict(text)

            prediction = result["prediction"]
            confidence = result["confidence"]

            reasons = Reasoning.explain(text, prediction)

            console.print(
                Panel.fit(
                    "[bold cyan]DKRYPT AI ANALYZER[/bold cyan]\n"
                    "[green]Developed by Kamesh S[/green]",
                    border_style="cyan"
                )
            )

            table = Table(title="Analysis Result", show_header=True)

            table.add_column("Field", style="cyan")
            table.add_column("Value", style="green")

            table.add_row("Algorithm", prediction.upper())
            table.add_row("Confidence", f"{confidence:.2f}%")

            console.print(table)

            if confidence < 70:
                console.print(
                    Panel(
                        "[yellow]Low confidence prediction. "
                        "The detected algorithm may not be correct.[/yellow]",
                        title="Warning",
                        border_style="yellow"
                    )
                )

            console.print("\n[bold yellow]Reasoning[/bold yellow]\n")

            if reasons:

                for reason in reasons:
                    console.print(f"[green]✓[/green] {reason}")

            else:

                console.print("[red]No reasoning available.[/red]")

            console.print("\n[bold magenta]Decoded Output[/bold magenta]\n")

            success, output = DecoderManager.decode(
                prediction,
                text
            )

            if success:

                console.print(
                    Panel(
                        output,
                        title="Decoded Data",
                        border_style="green"
                    )
                )

            else:

                console.print(
                    Panel(
                        output,
                        title="Information",
                        border_style="yellow"
                    )
                )

            console.print(
                Panel.fit(
                    "[bold green]Analysis Complete[/bold green]",
                    border_style="green"
                )
            )

        except Exception as e:

            console.print(
                Panel(
                    str(e),
                    title="Error",
                    border_style="red"
                )
            )


analyzer = Analyzer()