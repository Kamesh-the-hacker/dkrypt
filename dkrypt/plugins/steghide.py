"""
DKRYPT Steghide Plugin
Developed by Kamesh S
"""

import os
import shutil
import subprocess


class SteghidePlugin:

    @staticmethod
    def installed():

        return shutil.which("steghide") is not None

    @staticmethod
    def version():

        if not SteghidePlugin.installed():

            return None

        try:

            result = subprocess.run(
                ["steghide", "--version"],
                capture_output=True,
                text=True
            )

            return result.stdout.strip()

        except Exception:

            return None

    @staticmethod
    def info(path):

        if not SteghidePlugin.installed():

            return {

                "success": False,

                "error": "Steghide is not installed."

            }

        try:

            result = subprocess.run(

                [
                    "steghide",
                    "info",
                    path
                ],

                capture_output=True,

                text=True

            )

            return {

                "success": result.returncode == 0,

                "output": result.stdout,

                "error": result.stderr

            }

        except Exception as e:

            return {

                "success": False,

                "error": str(e)

            }

    @staticmethod
    def extract(

            path,

            password="",

            output="steg_output"

    ):

        if not SteghidePlugin.installed():

            return {

                "success": False,

                "error": "Steghide is not installed."

            }

        os.makedirs(

            output,

            exist_ok=True

        )

        try:

            result = subprocess.run(

                [

                    "steghide",

                    "extract",

                    "-sf",

                    path,

                    "-p",

                    password,

                    "-xf",

                    os.path.join(

                        output,

                        "hidden_data"

                    )

                ],

                capture_output=True,

                text=True

            )

            return {

                "success": result.returncode == 0,

                "output": result.stdout,

                "error": result.stderr,

                "directory": output

            }

        except Exception as e:

            return {

                "success": False,

                "error": str(e)

            }

    @staticmethod
    def analyze(path):

        report = {

            "tool": "Steghide",

            "installed": SteghidePlugin.installed(),

            "version": SteghidePlugin.version(),

            "info": None

        }

        if not report["installed"]:

            return report

        report["info"] = SteghidePlugin.info(path)

        return report


steghide = SteghidePlugin()