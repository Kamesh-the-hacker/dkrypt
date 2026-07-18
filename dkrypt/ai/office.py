"""
DKRYPT Office Utilities
Developed by Kamesh S
"""

from pathlib import Path

from docx import Document
from openpyxl import load_workbook
from pptx import Presentation


class Office:

    @staticmethod
    def is_supported(path):

        suffix = Path(path).suffix.lower()

        return suffix in {
            ".docx",
            ".xlsx",
            ".pptx"
        }

    @staticmethod
    def extract_text(path):

        suffix = Path(path).suffix.lower()

        text = ""

        if suffix == ".docx":

            doc = Document(path)

            for paragraph in doc.paragraphs:

                text += paragraph.text + "\n"

        elif suffix == ".xlsx":

            wb = load_workbook(path, data_only=True)

            for sheet in wb.worksheets:

                for row in sheet.iter_rows(values_only=True):

                    for cell in row:

                        if cell is not None:

                            text += str(cell) + "\n"

        elif suffix == ".pptx":

            prs = Presentation(path)

            for slide in prs.slides:

                for shape in slide.shapes:

                    if hasattr(shape, "text"):

                        text += shape.text + "\n"

        return text

    @staticmethod
    def metadata(path):

        suffix = Path(path).suffix.lower()

        if suffix == ".docx":

            props = Document(path).core_properties

            return {
                "title": props.title,
                "author": props.author,
                "subject": props.subject,
                "keywords": props.keywords,
                "comments": props.comments,
                "category": props.category
            }

        elif suffix == ".xlsx":

            props = load_workbook(
                path,
                read_only=True
            ).properties

            return {
                "title": props.title,
                "creator": props.creator,
                "subject": props.subject,
                "company": props.company
            }

        elif suffix == ".pptx":

            props = Presentation(path).core_properties

            return {
                "title": props.title,
                "author": props.author,
                "subject": props.subject,
                "keywords": props.keywords
            }

        return {}

    @staticmethod
    def page_count(path):

        suffix = Path(path).suffix.lower()

        if suffix == ".docx":

            return len(Document(path).paragraphs)

        elif suffix == ".xlsx":

            return len(load_workbook(path, read_only=True).sheetnames)

        elif suffix == ".pptx":

            return len(Presentation(path).slides)

        return 0


office = Office()