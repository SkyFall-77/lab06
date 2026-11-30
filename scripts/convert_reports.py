#!/usr/bin/env python3
"""Конвертация реальных Trivy JSON в XLSX/ODT с пакетами, версиями и слоями."""
from collections import Counter
import json
from pathlib import Path
import sys

from openpyxl import Workbook, load_workbook
from odf.opendocument import OpenDocumentText, load
from odf.text import H, P

HEADERS = ["Image", "Target", "Class", "Type", "ID", "Package", "Installed",
           "Fixed", "Severity", "Status", "Layer", "Title", "Reference"]


def rows_from(data):
    for result in data.get("Results") or []:
        for finding in result.get("Vulnerabilities") or []:
            yield [data.get("ArtifactName", ""), result.get("Target", ""),
                   result.get("Class", ""), result.get("Type", ""),
                   finding.get("VulnerabilityID", ""), finding.get("PkgName", ""),
                   finding.get("InstalledVersion", ""), finding.get("FixedVersion", ""),
                   finding.get("Severity", "UNKNOWN"), finding.get("Status", ""),
                   (finding.get("Layer") or {}).get("DiffID", ""),
                   finding.get("Title", ""), finding.get("PrimaryURL", "")]


def convert(root):
    paths = sorted((root / "json").glob("*.json"))
    if not paths:
        raise ValueError("Нет JSON: отсутствие отчётов не означает отсутствие CVE")
    summaries = []
    for source in paths:
        data = json.loads(source.read_text())
        if "ArtifactName" not in data or "SchemaVersion" not in data:
            raise ValueError(f"Не распознан Trivy JSON: {source}")
        rows = list(rows_from(data))
        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Vulnerabilities"
        sheet.append(HEADERS)
        for row in rows:
            sheet.append([str(value or "") for value in row])
        # Значения отчёта сохраняем текстом, включая строки с '='.
        for row in sheet:
            for cell in row:
                cell.data_type = "s"
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for column in sheet.columns:
            sheet.column_dimensions[column[0].column_letter].width = 24
        document = OpenDocumentText()
        document.text.addElement(H(outlinelevel=1, text=f"Trivy: {data['ArtifactName']}"))
        document.text.addElement(P(text=f"Записей пакет/CVE: {len(rows)}"))
        for row in rows:
            document.text.addElement(P(text=" | ".join(str(v or "") for v in row)))
        for folder in ("xlsx", "odt"):
            (root / folder).mkdir(parents=True, exist_ok=True)
        xlsx = root / "xlsx" / (source.stem + ".xlsx")
        odt = root / "odt" / (source.stem + ".odt")
        workbook.save(xlsx)
        document.save(str(odt))
        check = load_workbook(xlsx, read_only=True)
        assert check.active.max_row == len(rows) + 1
        check.close()
        load(str(odt))
        counts = Counter(row[8] for row in rows)
        summaries.append({"image": data["ArtifactName"], "rows": len(rows),
                          "unique_ids": len({row[4] for row in rows}),
                          "severity": dict(counts), "json": str(source),
                          "xlsx": str(xlsx), "odt": str(odt)})
    (root / "summary.json").write_text(json.dumps(summaries, ensure_ascii=False, indent=2))
    for item in summaries:
        print(item["image"], item["rows"], item["severity"])


if __name__ == "__main__":
    convert(Path(sys.argv[1] if len(sys.argv) > 1 else "audit_reports"))
