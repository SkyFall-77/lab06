#!/usr/bin/env python3
"""Создаёт черновик с фактическим выводом; анализ достижимости дополняется вручную."""
import json
from datetime import datetime
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
reports = root / "audit_reports"
summary = json.loads((reports / "summary.json").read_text())
cis = (reports / "text/docker-bench-security-cis.txt").read_text()
if "[PASS]" not in cis and "[WARN]" not in cis:
    raise SystemExit("CIS-вывод не содержит результатов проверок. Проверьте запуск Bench.")
text = (root / "docs/report-template.md").read_text()
text = text.replace("{{DATE}}", datetime.now().astimezone().date().isoformat())
versions = (reports / "text/versions.txt").read_text()
text = text.replace("{{VERSIONS}}", versions.rstrip())
table = ["| Образ | Записей пакет/CVE | Уникальных ID | HIGH | CRITICAL |",
         "| --- | ---: | ---: | ---: | ---: |"]
for item in summary:
    counts = item["severity"]
    table.append(f"| {item['image']} | {item['rows']} | {item['unique_ids']} | {counts.get('HIGH',0)} | {counts.get('CRITICAL',0)} |")
text = text.replace("{{SUMMARY}}", "\n".join(table))
counts = {status: len(re.findall(r"\[" + status + r"\]", cis))
          for status in ("PASS", "WARN", "INFO", "NOTE")}
text = text.replace("{{CIS_COUNTS}}", ", ".join(f"{key}: {value}" for key,value in counts.items()))
text = text.replace("{{CIS_OUTPUT}}", cis.rstrip())
samples = ["| Образ | ID | Пакет | Установлено | Исправлено | Severity | Слой DiffID |",
           "| --- | --- | --- | --- | --- | --- | --- |"]
for source in sorted((reports / "json").glob("*.json")):
    data = json.loads(source.read_text())
    sample_count = 0
    for result in data.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            if vuln.get("Severity") not in ("HIGH", "CRITICAL") or sample_count >= 5:
                continue
            sample_count += 1
            fields = [data.get("ArtifactName"), vuln.get("VulnerabilityID"),
                      vuln.get("PkgName"), vuln.get("InstalledVersion"),
                      vuln.get("FixedVersion") or "не указано", vuln.get("Severity"),
                      (vuln.get("Layer") or {}).get("DiffID") or "не указан"]
            samples.append("| " + " | ".join(str(v).replace("|", "\\|").replace("\n", " ") for v in fields) + " |")
text = text.replace("{{CVE_SAMPLES}}", "\n".join(samples))
text = text.replace(
    "TODO: перенести docs/analysis.md и сопоставить с результатами CIS. Сокращение CR на странице задания не расшифровано: при защите использую определение из лекции.",
    (root / "docs/analysis.md").read_text().replace("# Разбор конфигураций и рисков", "### Статический разбор", 1).replace("\n## ", "\n### ")
    + "\n\nTODO: сопоставить статический разбор с фактическими результатами CIS."
)
configs = []
for name in ("docker-compose.yml", "vulnerable-app.yml"):
    configs.append(f"### hardened/{name}\n\n```yaml\n" +
                   (root / "hardened" / name).read_text() + "```\n")
text = text.replace(
    "TODO: вставить оба исправленных YAML и фактические результаты запуска и повторного аудита. Отметить подтверждённые изменения и оставшиеся проблемы.",
    "\n".join(configs) + "\nTODO: добавить фактические результаты запуска и повторного аудита. Отметить подтверждённые изменения и оставшиеся проблемы."
)
target = root / "lab06_report.md"
if target.exists():
    raise SystemExit("lab06_report.md уже существует. Сохраните правки и выберите новое имя вручную.")
target.write_text(text)
print(target)
