"""
DKRYPT PNG Chunk Analyzer
Developed by Kamesh S
"""

import struct
import zlib


class PNGChunkAnalyzer:

    @staticmethod
    def analyze(path):

        report = {

            "valid_png": False,

            "chunks": [],

            "text": [],

            "compressed_text": [],

            "international_text": [],

            "possible_embedded": []

        }

        with open(path, "rb") as f:

            data = f.read()

        # PNG Signature
        if data[:8] != b"\x89PNG\r\n\x1a\n":

            return report

        report["valid_png"] = True

        offset = 8

        while offset < len(data):

            if offset + 8 > len(data):
                break

            length = struct.unpack(

                ">I",

                data[offset:offset + 4]

            )[0]

            offset += 4

            chunk_type = data[
                offset:offset + 4
            ].decode(

                "latin1",

                errors="ignore"

            )

            offset += 4

            chunk_data = data[
                offset:offset + length
            ]

            offset += length

            crc = data[
                offset:offset + 4
            ].hex()

            offset += 4

            report["chunks"].append({

                "type": chunk_type,

                "length": length,

                "crc": crc

            })

            # -------------------------
            # tEXt
            # -------------------------

            if chunk_type == "tEXt":

                try:

                    report["text"].append(

                        chunk_data.decode(

                            "latin1"

                        )

                    )

                except:

                    pass

            # -------------------------
            # zTXt
            # -------------------------

            elif chunk_type == "zTXt":

                try:

                    keyword, compressed = chunk_data.split(

                        b"\x00",

                        1

                    )

                    compressed = compressed[2:]

                    text = zlib.decompress(

                        compressed

                    ).decode(

                        "utf-8",

                        errors="ignore"

                    )

                    report["compressed_text"].append({

                        "keyword": keyword.decode(),

                        "text": text

                    })

                except:

                    pass

            # -------------------------
            # iTXt
            # -------------------------

            elif chunk_type == "iTXt":

                try:

                    report["international_text"].append(

                        chunk_data.decode(

                            "utf-8",

                            errors="ignore"

                        )

                    )

                except:

                    pass

        # -------------------------
        # Embedded Files
        # -------------------------

        signatures = {

            b"PK\x03\x04": "ZIP",

            b"Rar!": "RAR",

            b"\x7FELF": "ELF",

            b"MZ": "PE",

            b"%PDF": "PDF",

            b"\x89PNG": "PNG",

            b"GIF89a": "GIF",

            b"GIF87a": "GIF"

        }

        for sig, name in signatures.items():

            index = data.find(sig)

            if index > 8:

                report["possible_embedded"].append({

                    "type": name,

                    "offset": index

                })

        return report


png_chunks = PNGChunkAnalyzer()