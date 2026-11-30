#!/usr/bin/env python3
"""Формирует отчёт из реальных локальных файлов. Не публикует его автоматически."""
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import shutil
from zoneinfo import ZoneInfo

from openpyxl import load_workbook
from odf import teletype
from odf.opendocument import load as load_odt

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "audit_reports"


def read(path):
    return path.read_text(encoding="utf-8", errors="replace")


def cell(value):
    return str(value or "—").replace("|", "\\|").replace("\n", " ")


def table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    return "\n".join(lines + ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows])


def block(text, language="text"):
    fence = "````" if "```" in text else "```"
    return f"{fence}{language}\n{text.rstrip()}\n{fence}"


def cis(name):
    text = read(REPORTS / "cis16" / name)
    metadata_path = REPORTS / "cis16" / (name + ".json")
    metadata = json.loads(read(metadata_path)) if metadata_path.exists() else {}
    version = metadata.get("dockerbenchsecurity")
    banner = re.search(r"(?:CIS Docker Benchmark|Docker Bench for Security)\s+v?1\.6\.0", text)
    if (version is not None and version != "1.6.0") or (not banner and version != "1.6.0"):
        raise ValueError(f"Не подтверждена версия 1.6.0 в {name}")
    if re.search(r"bad number|Error connecting to docker daemon", text, re.I):
        raise ValueError(f"В {name} есть ошибка выполнения аудитора")
    checks = {i: (s, title) for s, i, title in re.findall(
        r"^\[(PASS|WARN|INFO|NOTE)\]\s+(\d+(?:\.\d+)+)\s+-\s+(.*)$", text, re.M)}
    metrics = dict(re.findall(r"\[INFO\]\s+(Checks|Score):\s*(-?\d+)", text))
    if not checks or not {"Checks", "Score"}.issubset(metrics):
        raise ValueError(f"Неполный журнал {name}")
    return text, checks, metrics


def load_findings(folder):
    summary = json.loads(read(folder / "summary.json"))
    output = []
    for item in summary:
        name = Path(item["json"]).name
        data = json.loads(read(folder / "json" / name))
        rows = [(result, vuln) for result in data.get("Results") or []
                for vuln in result.get("Vulnerabilities") or []]
        if len(rows) != item["rows"]:
            raise ValueError(f"Сводка и JSON расходятся: {name}")
        output.append((item, data, rows))
    if not output:
        raise ValueError(f"Пустая сводка: {folder}")
    return output


def main():
    before_text, before, bm = cis("before.log")
    after_text, after, am = cis("after.log")
    if bm["Checks"] != am["Checks"] or set(before) != set(after):
        raise ValueError("Наборы проверок до и после различаются")
    initial = load_findings(REPORTS)
    final = load_findings(REPORTS / "after")
    textdir = REPORTS / "text"
    if json.loads(read(textdir / "fixed-health.txt")).get("status") != "ok":
        raise ValueError("Не подтверждён /health основного стенда")
    if "Hardened lab06 web" not in read(textdir / "fixed-standalone.txt"):
        raise ValueError("Не подтверждён HTTP второго стенда")
    if "Lab06 audit fixture" not in read(textdir / "fixed-database.txt"):
        raise ValueError("Не подтверждён SELECT к исправленной БД")
    cleanup = read(textdir / "cleanup.txt")
    if "LAB06_CLEANUP_COMPLETED:" not in cleanup:
        raise ValueError("Нет подтверждения очистки; выполните bash scripts/cleanup_lab.sh")

    format_rows = []
    for folder, records in ((REPORTS, initial), (REPORTS / "after", final)):
        for item, data, rows in records:
            stem = Path(item["json"]).stem
            book = load_workbook(folder / "xlsx" / (stem + ".xlsx"), read_only=True)
            try:
                sheet = book.active
                values = list(sheet.iter_rows(values_only=True))
            finally:
                book.close()
            expected = Counter(str(v.get("VulnerabilityID") or "") for _, v in rows)
            actual = Counter(str(row[4] or "") for row in values[1:])
            if expected != actual or len(values) - 1 != len(rows):
                raise ValueError(f"XLSX расходится с JSON: {stem}")
            document = load_odt(str(folder / "odt" / (stem + ".odt")))
            odt_text = teletype.extractText(document.text)
            if any(ident and ident not in odt_text for ident in expected):
                raise ValueError(f"В ODT отсутствуют идентификаторы: {stem}")
            format_rows.append(["до" if folder == REPORTS else "после", item["image"],
                                len(rows), "идентификаторы и строки совпадают", "открыт; ID присутствуют"])

    parts = []
    add = parts.append
    def section(title, command, explanation, output=None):
        add("## " + title)
        add(block(command, "bash"))
        add(explanation)
        if output is not None:
            add(block(output))

    add("# Лабораторная работа №6 — Docker CIS Benchmark и Trivy")
    add("**Автор:** Никита Акиньшин  \n**Группа:** ИУ10-96  \n**GitHub:** SkyFall-77  \n"
        "**Дата формирования:** " + datetime.now(ZoneInfo("Europe/Moscow")).date().isoformat())
    add("**Задание:** https://course.geminishkv.tech/labs/basic/lab06/\n\n"
        "**Репозиторий:** https://github.com/SkyFall-77/lab06 — адрес для публикации; доступность проверяется при сдаче.")
    add("## Цель работы\n\nЯ проверил конфигурацию Docker и контейнеров, просканировал образы на известные CVE, "
        "предложил изменения конфигурации и сравнил результаты аудита исходного и исправленного стендов.")
    section("1. Окружение и инструменты", "sudo docker version\nsudo docker compose version\ntrivy --version",
            "Я использовал Kali Linux, Docker Engine, Compose и Trivy. Для Python-конвертации установил "
            "openpyxl и odfpy в venv. Фактические версии из журнала аудита:", read(textdir / "versions.txt"))
    section("2. Подготовка и запуск исходных стендов",
            "python3 -m venv venv\nsource venv/bin/activate\npython -m pip install openpyxl odfpy\n"
            "chmod +x audit.sh\nsudo docker compose -p lab06 up --build -d\n"
            "sudo docker compose -p lab06-vuln -f vulnerable-app.yml up -d",
            "Я разделил стенды именами проектов. -p задаёт проект, -f выбирает YAML, --build собирает приложение, "
            "-d запускает сервисы в фоне. chmod +x разрешает исполнение скрипта. В исходниках преподавателя "
            "отсутствовали файлы приложения и SQL-инициализации; я добавил их и исправил конфигурацию Nginx. "
            "Полный перечень изменений сохранён в docs/changes.md; исходные файлы оставлены в upstream/.")
    if (textdir / "baseline-status.txt").exists():
        add(block(read(textdir / "baseline-status.txt")))
    section("3. Сканирование образов и выбор версии CIS",
            'sudo env "PATH=$PATH" ./audit.sh',
            "Я просканировал образы обоих стендов. PATH сохраняет доступ к Python из venv. "
            "Trivy использовал --image-src docker для локальных образов, --scanners vuln для анализа CVE, "
            "--format json и --output для сохранения результата, --timeout 15m для ограничения времени. "
            "--exit-code 0 не превращает наличие CVE в техническую ошибку; ошибки запуска и сети учитываются отдельно.")
    add("Первый запуск готового docker/docker-bench-security:latest использовал устаревший Bench 1.3.4 "
        "с CIS 1.1.0 и выдал ошибку разбора версии Docker. Для итогового сравнения я использовал одинаковые "
        "исходники Bench 1.6.0, запускаемые на хосте. Старые оценки по 105 проверкам не смешиваю с итоговыми "
        "результатами. [Официальная инструкция](https://github.com/docker/docker-bench-security) предупреждает "
        "об устаревшем готовом образе и описывает запуск на хосте.")
    section("4. Итоговый аудит CIS 1.6.0",
            'cd ~/appsec/lab06/.tools/docker-bench-security-cis16\n'
            'sudo sh docker-bench-security.sh -b -l "$HOME/appsec/lab06/audit_reports/cis16/before.log"\n'
            '# after.log получен той же командой на исправленных стендах',
            "Я проверил два состояния одной версией аудитора. -b отключает цвет, -l задаёт файл журнала. "
            "Docker Bench проверяет весь хост; упоминания других лабораторных рассматриваю отдельно. "
            "PASS для неиспользуемого Swarm не является проверкой действующего Swarm-кластера.")
    add(table(["Показатель", "Исходный стенд", "Исправленный стенд"],
              [["Checks", bm["Checks"], am["Checks"]], ["Score", bm["Score"], am["Score"]]]))
    changed = [[i, before[i][0], after[i][0], after[i][1]] for i in before if before[i][0] != after[i][0]]
    improved = sum(1 for row in changed if row[1:3] == ["WARN", "PASS"])
    add(f"Я сопоставил одинаковые номера проверок: {improved} перешли из WARN в PASS. Score не трактую как процент соответствия.")
    add(table(["CIS ID", "До", "После", "Проверка"], changed))
    add("### Оставшиеся WARN после исправления\n\n" + block("\n".join(
        line for line in after_text.splitlines() if line.startswith("[WARN]"))))
    add("Настройки хоста (auditd, user namespace, журналирование и другие оставшиеся пункты) "
        "требуют отдельного решения. У двух Nginx отсутствуют runtime healthcheck; это остаётся замечанием. "
        "Успешные HTTP-запросы ниже проверяют текущую работоспособность, но не заменяют постоянный healthcheck.")
    add("## 5. Результаты Trivy")
    for title, records in (("Исходные образы", initial), ("Образы исправленного стенда и аудитора", final)):
        add("### " + title)
        add(table(["Образ", "Пакет/CVE", "Уникальных ID в образе", "HIGH", "CRITICAL"],
                  [[i["image"], i["rows"], i["unique_ids"], i["severity"].get("HIGH", 0),
                    i["severity"].get("CRITICAL", 0)] for i, _, _ in records]))
    add("Я различаю записи пакет/CVE и уникальные идентификаторы. Одна CVE может повторяться в разных "
        "пакетах и образах. Набор образов до и после различается; разницу сумм не считаю числом исправленных CVE. "
        "Настройка Compose не обновляла пакеты. Для устранения находок нужны изменения образов и зависимостей.")
    add("## 6. Анализ файлов XLSX и ODT")
    add("Я программно открыл созданные XLSX и ODT, сопоставил количество строк и наборы ID в XLSX с JSON, "
        "проверил наличие ID в ODT. Это проверка содержимого файлов, а не заявление о ручном просмотре в LibreOffice.")
    add(table(["Состояние", "Образ", "Записей JSON", "XLSX", "ODT"], format_rows))
    add("Для анализа я использовал ID, пакет, Installed/Fixed Version, Severity, Class/Type, Target и Layer.DiffID. "
        "Выборочные записи и разбор приведены далее; конвертация формата сама по себе не подтверждает эксплуатацию.")
    add(read(ROOT / "docs/cve-analysis.md"))
    selected_ids = {"CVE-2023-30861", "CVE-2024-34069", "CVE-2025-66418", "CVE-2026-23949",
                    "CVE-2026-24049", "CVE-2025-68121", "CVE-2026-11979", "CVE-2019-9893", "CVE-2019-14697"}
    selected = []
    for item, _, rows in initial:
        for result, v in rows:
            if v.get("VulnerabilityID") in selected_ids:
                selected.append([item["image"], result.get("Target"), v.get("VulnerabilityID"),
                                 v.get("PkgName"), v.get("InstalledVersion"), v.get("FixedVersion"),
                                 v.get("Severity"), (v.get("Layer") or {}).get("DiffID")])
    add("### Фактические записи выбранных CVE из JSON\n\n" + table(
        ["Образ", "Target", "CVE", "Пакет", "Installed", "Fixed", "Severity", "Layer.DiffID"], selected))
    add("## 7. Причины ошибок конфигурации, сценарии и риски")
    analysis = read(ROOT / "docs/analysis.md").split("## Как установить происхождение CVE")[0]
    analysis = analysis.replace("# Разбор конфигураций и рисков", "### Статический анализ", 1)
    analysis = analysis.replace("Для итогового отчёта сопоставьте пункты с реальными docker inspect, CIS и Trivy.",
                                "Результаты CIS и Trivy сопоставлены с конфигурациями в разделах выше.")
    analysis = analysis.replace("Заполнить после проверки пакета, версии, функции и доступного пути атаки",
                                "Зависит от достижимости функции; проверка эксплуатацией не выполнялась")
    add(analysis.replace("\n## ", "\n### "))
    add("## 8. Предложенные исправленные YAML")
    for name in ("docker-compose.yml", "vulnerable-app.yml"):
        add("### hardened/" + name + "\n\n" + block(read(ROOT / "hardened" / name), "yaml"))
    add("Я сохранил стандартные профили безопасности, убрал опасные mounts и общие namespaces, "
        "ограничил CPU/RAM/PID и запись в корневую ФС. БД не публикуется на хост. Пароль БД читается "
        "из файла Compose secret; секретный файл не включаю в Git и отчёт. Локальные Compose secrets "
        "не означают шифрование файла на хосте. Приложение не использует БД и сессии: PostgreSQL "
        "проверяется отдельным SELECT, ненужные DB_URL и APP_SECRET_KEY в исправленном варианте удалены.")
    section("9. Работоспособность исправленных стендов",
            "sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml up -d --pull never --wait --wait-timeout 120\n"
            "sudo docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml up -d --pull never --wait --wait-timeout 120\n"
            "curl --fail -sS http://127.0.0.1:8082/health\ncurl --fail -sS http://127.0.0.1:8083/\n"
            "sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml exec -T db psql -U vulnuser -d vulnapp -c 'SELECT * FROM lab_demo;'",
            "Я подтвердил HTTP и SQL после запуска. --pull never сохраняет локальные образы, --wait ожидает "
            "запуск и существующие healthcheck, --wait-timeout ограничивает ожидание. Само сообщение Healthy "
            "от compose up --wait не доказывает наличие настроенного healthcheck у каждого сервиса. "
            "-T отключает TTY при выполнении команды внутри контейнера, curl --fail возвращает ошибку для HTTP-ошибок.")
    for name in ("fixed-status.txt", "fixed-health.txt", "fixed-standalone-status.txt", "fixed-standalone.txt", "fixed-database.txt"):
        add("### " + name + "\n\n" + block(read(textdir / name)))
    add("## 10. CIS и Trivy: сравнение подходов\n\n" + table(
        ["Подход", "Предмет проверки", "Применение"],
        [["Docker Bench / CIS", "Конфигурация хоста, daemon, файлов, образов и контейнеров", "Аудит хоста и параметров развёртывания"],
         ["Trivy image --scanners vuln", "Известные уязвимости пакетов образа", "При сборке, перед публикацией и после обновления базы CVE"]]))
    add("Я использую эти проверки совместно. Улучшение контейнерной изоляции уменьшает последствия "
        "компрометации, а обновление компонентов устраняет конкретные ошибки в коде зависимостей. "
        "Выполненное сравнение подтверждает изменения конфигурации; устранение всех CVE я не заявляю.")
    section("11. Остановка и очистка", "bash scripts/cleanup_lab.sh",
            "Я остановил и удалил контейнеры и сети четырёх проектов лабораторной. down выполняется без -v: "
            "учебные volumes сохранены. Общий docker system prune -f не выполнял, чтобы не удалять "
            "неиспользуемые ресурсы остальных лабораторных. Отчёты и исходники сохранены. После формирования "
            "отчёта окружение Python удаляется отдельно командой deactivate и rm -rf -- venv; "
            "результат этого удаления данным отчётом заранее не подтверждается.", cleanup)
    add("## Вывод\n\nЯ проверил исходные и исправленные стенды одинаковой версией CIS 1.6.0. "
        f"Количество проверок — {am['Checks']}; Score изменился с {bm['Score']} до {am['Score']}, "
        f"{improved} проверок перешли из WARN в PASS. Подтвердил работоспособность исправленных сервисов. "
        "Проанализировал известные CVE, типы компонентов и слои, сохранил и сопоставил JSON/XLSX/ODT. "
        "Отдельно зафиксировал неподтверждённые условия эксплуатации, оставшиеся предупреждения "
        "и необходимость обновления пакетов. Принятие работы и approve выполняет преподаватель.")
    output = ROOT / "lab06_report.md"
    content = "\n\n".join(parts) + "\n"
    if "TODO" in content or "{{DATE}}" in content:
        raise ValueError("В отчёте остался шаблонный маркер")
    if output.exists():
        backup = ROOT / ("lab06_report.backup-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".md")
        shutil.copy2(output, backup)
        print("Previous report retained:", backup.name)
    output.write_text(content, encoding="utf-8")
    print("Report:", output)
    print(f"CIS: {bm['Checks']} checks; score {bm['Score']} -> {am['Score']}; WARN -> PASS: {improved}")
    print("XLSX/ODT pairs inspected:", len(format_rows))


if __name__ == "__main__":
    main()
