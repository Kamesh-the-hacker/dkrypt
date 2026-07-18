"""
DKRYPT PDF Utilities
Developed by Kamesh S
"""

from pathlib import Path

from pypdf import PdfReader


class PDF:

    @staticmethod
    def open(path):

        return PdfReader(path)

    @staticmethod
    def metadata(path):

        reader = PdfReader(path)

        return reader.metadata or {}

    @staticmethod
    def page_count(path):

        reader = PdfReader(path)

        return len(reader.pages)

    @staticmethod
    def extract_text(path):

        reader = PdfReader(path)

        text = ""

        for page in reader.pages:

            try:

                page_text = page.extract_text()

                if page_text:

                    text += page_text + "\n"

            except Exception:

                pass

        return text

    @staticmethod
    def is_pdf(path):

        file = Path(path)

        if not file.exists():

            return False

        with open(file, "rb") as f:

            return f.read(5) == b"%PDF-"


pdf = PDF()