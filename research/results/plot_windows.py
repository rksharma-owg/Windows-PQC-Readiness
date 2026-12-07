"""Plot Windows scan timing from the validated fixture summary (requires ReportLab)."""
import json
import sys
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.pdfgen import canvas

summary = json.loads(Path(sys.argv[1]).read_text())
labels = {
    "windows-2022": "Server 2022 x64",
    "windows-2025": "Server 2025 x64",
    "windows-11-arm": "Windows 11 Arm64",
}
chart = canvas.Canvas(sys.argv[2], pagesize=(245, 161), invariant=True)
chart.setTitle("Wall time by Windows fixture scan attempt")
chart.setFont("Helvetica", 8)
chart.setFillColor(HexColor("#243243"))
for value in range(0, 15, 2):
    y = 31 + value * 8
    chart.setStrokeColor(HexColor("#d4dce5"))
    chart.line(32, y, 235, y)
    chart.drawRightString(27, y - 2.5, str(value))
chart.setStrokeColor(HexColor("#243243"))
chart.line(32, 31, 235, 31)
chart.line(32, 31, 32, 143)
for i, x in enumerate((45, 135, 225), start=1):
    chart.drawCentredString(x, 19, str(i))
chart.drawCentredString(135, 5, "Scan attempt")
chart.saveState()
chart.translate(9, 88)
chart.rotate(90)
chart.drawCentredString(0, 0, "Wall time (s)")
chart.restoreState()
for legend, (row, color) in enumerate(zip(summary, ("#1b5179", "#a14328", "#18705f"), strict=True)):
    points = [(x, 31 + ms * .008) for x, ms in zip((45, 135, 225), row["collector_ms_in_order"], strict=True)]
    chart.setStrokeColor(HexColor(color))
    chart.setFillColor(HexColor(color))
    chart.setLineWidth(1)
    for (x1, y1), (x2, y2) in zip(points, points[1:]):
        chart.line(x1, y1, x2, y2)
    for x, y in points:
        chart.circle(x, y, 1.6, stroke=0, fill=1)
    chart.line(152, 137 - legend * 11, 161, 137 - legend * 11)
    chart.drawString(165, 134 - legend * 11, labels[row["platform"]])
chart.save()
