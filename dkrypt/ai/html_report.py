"""
DKRYPT HTML Report Generator
Developed by Kamesh S
"""

from datetime import datetime
from pathlib import Path
import json


class HTMLReport:

    @staticmethod
    def generate(report, output="report.html"):

        output = Path(output)

        html = f"""
<!DOCTYPE html>
<html>

<head>

<meta charset="utf-8">

<title>DKRYPT Report</title>

<style>

body{{
background:#111;
color:#eee;
font-family:Arial;
margin:40px;
}}

h1,h2{{
color:#00ff88;
}}

table{{
border-collapse:collapse;
width:100%;
margin-bottom:20px;
}}

td,th{{
border:1px solid #444;
padding:8px;
}}

pre{{
background:#222;
padding:15px;
overflow:auto;
}}

.good{{
color:#00ff88;
}}

.warn{{
color:orange;
}}

.bad{{
color:red;
}}

</style>

</head>

<body>

<h1>DKRYPT Analysis Report</h1>

<p>
Generated :
{datetime.now()}
</p>

<h2>Summary</h2>

<table>

<tr>
<th>Analyzer</th>
<td>{report.get("analyzer")}</td>
</tr>

<tr>
<th>Type</th>
<td>{report.get("type")}</td>
</tr>

<tr>
<th>Analysis Time</th>
<td>{report.get("analysis_time")} sec</td>
</tr>

</table>

<h2>Risk</h2>

<pre>
{json.dumps(report.get("risk", {}), indent=4)}
</pre>

<h2>Entropy</h2>

<pre>
{json.dumps(report.get("entropy", {}), indent=4)}
</pre>

<h2>Hashes</h2>

<pre>
{json.dumps(report.get("hashes", {}), indent=4)}
</pre>

<h2>Report</h2>

<pre>
{json.dumps(report.get("report", {}), indent=4)}
</pre>

</body>

</html>
"""

        output.write_text(
            html,
            encoding="utf-8"
        )

        return {

            "status": "success",

            "output": str(output)

        }


html_report = HTMLReport()