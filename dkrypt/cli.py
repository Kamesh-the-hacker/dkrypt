import base64
import json
import re
import sys
import typer
from rich.console import Console
from rich.panel import Panel

from dkrypt.ai.universal_analyzer import universal_analyzer
from dkrypt.plugins.lsb import LSBAnalyzer
from . import __version__

console = Console()

app = typer.Typer(
    name="dkrypt",
    help="🔐 Dkrypt - AI Powered Data Format Analyzer",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich"
)


def banner():
    console.print(r"""
██████╗ ██╗  ██╗██████╗ ██╗    ██╗██████╗ ████████╗
██╔══██╗██║ ██╔╝██╔══██╗╚██╗  ██╔╝██╔══██╗╚══██╔══╝
██║  ██║█████╔╝ ██████╔╝ ╚████╔╝ ██████╔╝   ██║
██║  ██║██╔═██╗ ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║
██████╔╝██║  ██╗██║  ██╗   ██║   ██║        ██║
╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝

        AI Powered Data Format Analyzer
            Developed by Kamesh S
""", style="bold cyan")


@app.callback(invoke_without_command=True)
def main():
    """
    Dkrypt CLI
    """
    pass


@app.command()
def version():
    """Show version"""
    banner()
    console.print(f"[bold green]Version : {__version__}[/bold green]")


@app.command()
def about():
    """About Dkrypt"""
    banner()

    console.print(
        Panel.fit(
            f"""
🔐 DKRYPT

AI Powered Data Format Analyzer

Version      : {__version__}

Developer    : Kamesh S

Features
---------
• AI Format Detection
• Smart Decoder
• Hash Identification
• JWT Analyzer
• Multi-layer Decoding
• Report Generation

GitHub
-------
https://github.com/kamesh-the-hacker

License
-------
MIT

© 2026 Kamesh S
""",
            title="About Dkrypt",
            border_style="cyan"
        )
    )


@app.command()
def analyze(
    path: str = typer.Argument(..., help="File to analyze"),
    prefix: str = typer.Option(
        None,
        "--prefix",
        "-p",
        help="Expected CTF flag prefix (FLAG, HTB, picoCTF...)"
    ),
    output: str = typer.Option(
        None,
        "--output",
        "-o",
        help="Save report to JSON file"
    ),
    quiet: bool = typer.Option(
        False,
        "--quiet",
        "-q",
        help="Hide startup banner"
    )
):
    """Analyze a file"""
    if not quiet:
        banner()

    if prefix:
        if not quiet:
            console.print(
                f"[*] Configuring dynamic flag prefix: '{prefix}'",
                style="dim",
                highlight=False
            )
        LSBAnalyzer.set_flag_prefix(prefix)

    result = universal_analyzer.analyze(path)

    if output:
        with open(output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=4)
        if not quiet:
            console.print(f"[green]✔ Report saved to {output}[/green]")

    console.print_json(json.dumps(result))


@app.command()
def a(
    path: str,
    prefix: str = typer.Option(None, "--prefix", "-p"),
    output: str = typer.Option(None, "--output", "-o"),
    quiet: bool = typer.Option(False, "--quiet", "-q")
):
    """Alias for analyze"""
    analyze(path, prefix, output, quiet)


@app.command()
def decode(text: str):
    """Decode input (Base64, Hex, Binary, etc.)"""
    banner()

    cleaned_text = text.strip()
    detected_format = "Unknown/Plain Text"
    decoded_output = cleaned_text

    try:
        # 1. Try Hex Decoding
        hex_clean = re.sub(r'[\s:]', '', cleaned_text)
        if re.match(r'^[0-9a-fA-F]+$', hex_clean) and len(hex_clean) % 2 == 0:
            decoded_output = bytes.fromhex(hex_clean).decode('utf-8', errors='ignore')
            detected_format = "Hexadecimal"
            
        # 2. Try Base64 Decoding
        elif re.match(r'^[A-Za-z0-9+/=]+$', cleaned_text) and len(cleaned_text) % 4 == 0:
            decoded_bytes = base64.b64decode(cleaned_text, validate=True)
            decoded_output = decoded_bytes.decode('utf-8', errors='ignore')
            detected_format = "Base64"
            
        # 3. Try Binary Decoding
        elif re.match(r'^[01\s]+$', cleaned_text) and len(cleaned_text.replace(" ", "")) % 8 == 0:
            binary_pure = cleaned_text.replace(" ", "")
            decoded_output = "".join(
                chr(int(binary_pure[i:i+8], 2)) 
                for i in range(0, len(binary_pure), 8)
            )
            detected_format = "Binary"

    except Exception as e:
        detected_format = "Error during decoding"
        decoded_output = f"[red]Failed to parse format safely: {str(e)}[/red]"

    if decoded_output == cleaned_text and detected_format == "Unknown/Plain Text":
        panel_content = f"[yellow]Could not automatically decode this format.[/yellow]\n\n[bold]Original Text:[/bold]\n{text}"
    else:
        panel_content = f"""[bold cyan]Detected Format:[/bold cyan] {detected_format}

[bold green]Decoded Output:[/bold green]
----------------
{decoded_output}"""

    console.print(
        Panel.fit(
            panel_content,
            title="🔓 Decode Result",
            border_style="green" if detected_format != "Unknown/Plain Text" else "yellow"
        )
    )


@app.command()
def d(text: str):
    """Alias for decode"""
    decode(text)


@app.command()
def help():
    """Custom help"""
    banner()

    console.print(
        Panel.fit(
            """
Usage
-----

dkrypt <command> [arguments]

Commands
--------

analyze      Analyze file (supports -p, -o, -q)
a            Analyze shortcut

decode       Decode input
d            Decode shortcut

about        About Dkrypt

version      Show version

help         Show help

Examples
--------

dkrypt analyze image.png
dkrypt analyze image.png --prefix FLAG
dkrypt analyze image.png -p HTB
dkrypt analyze image.png -o report.json
dkrypt analyze image.png -p FLAG -o report.json
dkrypt analyze image.png --quiet
dkrypt a image.png -p FLAG

dkrypt decode "SGVsbG8="
dkrypt d "SGVsbG8="

python -m dkrypt analyze image.png --prefix FLAG
""",
            title="Help",
            border_style="green"
        )
    )


if __name__ == "__main__":
    app()