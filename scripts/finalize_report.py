#!/usr/bin/env python3
"""Отчёт по точным пунктам 1–13 задания Lab06."""
import json
import os
import re
from report_evidence import ROOT, REPORTS, read, block, table, cis, load_findings
import report_evidence

TITLES = [
    "Установка Docker Engine, Compose, Trivy и образа docker-bench-security",
    "Проверка Docker и разрешение выполнения audit.sh",
    "Развёртывание уязвимого приложения отдельными стендами",
    "Запуск audit.sh из venv и анализ вывода и конвертации",
    "Анализ уязвимостей и причин их возникновения",
    "Влияние уязвимостей и сценарии атак",
    "Оценка рисков ИБ, сценарии CR/DL и исправленные YAML",
    "Анализ уязвимостей из файлов ODT и XLSX",
    "Подготовка отчёта gist",
    "Очистка venv, остановка приложения и очистка контейнеров",
    "Сканирование образов из docker-compose.yml через Trivy",
    "Происхождение уязвимостей по слоям и меры снижения",
    "Сравнение CIS Docker Benchmark и Trivy",
]


def main():
    # Проверяет настоящие JSON/XLSX/ODT, HTTP/SQL и журналы; сохраняет старый отчёт.
    report_evidence.main()
    path = ROOT / "lab06_report.md"
    original = read(path)
    sections = {}
    for match in re.finditer(r"^## (\d+)\. [^\n]*\n(.*?)(?=^## \d+\.|^## Вывод|\Z)", original, re.M | re.S):
        sections[int(match[1])] = match[2].strip()
    prefix = original.split("## Цель работы", 1)[0].strip()
    chunks = [prefix]
    def point(number, content):
        # Вложенные разделы никогда не становятся основными пунктами задания.
        content = re.sub(r"^## ", "### ", content, flags=re.M)
        chunks.append(f"## {number}. {TITLES[number - 1]}\n\n" + content.strip())
    def command(cmd, explanation, result=None, analysis=None):
        out = "**Команды:**\n\n" + block(cmd, "bash") + "\n\n**Объяснение:** " + explanation
        if result is not None: out += "\n\n**Вывод / результаты:**\n\n" + result
        if analysis: out += "\n\n**Разбор вывода:** " + analysis
        return out
    def body(number):
        # Форматируем существующие проверенные команды и данные без изменения значений.
        text = sections[number]
        if text.startswith("```bash"):
            text = "**Команды:**\n\n" + text
            text = text.replace("```\n\n", "```\n\n**Объяснение и разбор вывода:** ", 1)
        return text

    point(1, command("sudo apt install trivy\nsudo docker pull docker/docker-bench-security:latest\n"
                     "sudo docker version\nsudo docker compose version\ntrivy --version",
                     "Docker и Compose уже были установлены в лабораторной №5. Я установил Trivy пакетом Kali, "
                     "а docker pull загрузил образ аудитора. version/--version выводят версии инструментов.",
                     block(read(REPORTS / "text/versions.txt")),
                     "CLI и сервер Docker доступны. Docker повторно не переустанавливал. Ограничение старого образа "
                     "аудитора исправил запуском исходников Bench 1.6.0; это описано в пункте 4."))
    point(2, command("sudo docker version\nsudo docker compose version\nchmod +x audit.sh\n"
                     "test -x audit.sh && echo 'audit.sh: executable'",
                     "Я проверил Docker и разрешил запуск audit.sh. chmod +x добавляет право исполнения, "
                     "test -x проверяет его. Версии CLI/Server приведены в пункте 1.",
                     block("audit.sh: " + ("executable" if os.access(ROOT / "audit.sh", os.X_OK) else "NOT executable")),
                     "Состояние права исполнения определено генератором по текущему файлу. Работа Docker также "
                     "подтверждается фактическими запусками контейнеров."))
    statuses = []
    for name in ("baseline-status.txt", "vuln-status.txt"):
        if (REPORTS / "text" / name).exists(): statuses.append(block(read(REPORTS / "text" / name)))
    point(3, command("sudo docker compose -p lab06 config --quiet\nsudo docker compose -p lab06 up --build -d\n"
                     "sudo docker compose -p lab06-vuln -f vulnerable-app.yml up -d\n"
                     "sudo docker compose -p lab06 ps -a\nsudo docker compose -p lab06-vuln -f vulnerable-app.yml ps -a",
                     "-p задаёт отдельный проект, -f выбирает YAML, --build собирает приложение, -d запускает "
                     "в фоне. ps -a показывает также завершившиеся сервисы, config --quiet проверяет настройки.",
                     "\n\n".join(statuses),
                     "Проекты разделены, чтобы сервисы с одинаковыми именами не пересоздавались. Для запуска "
                     "я добавил отсутствовавшие app/app.py и db/init.sql и исправил nginx.conf; исходные файлы сохранены в upstream/."))
    point(4, command('python3 -m venv venv\nsource venv/bin/activate\npython -m pip install openpyxl odfpy\n'
                     'sudo env "PATH=$PATH" ./audit.sh',
                     "venv изолирует библиотеки, source активирует окружение, pip устанавливает openpyxl/odfpy. "
                     "env сохраняет PATH с Python из venv при sudo. Скрипт выполняет аудит, Trivy и конвертацию.")
          + "\n\nПервый запуск" + sections[3].split("Первый запуск", 1)[-1]
          + "\n\n" + body(4)
          + "\n\n" + block("\n".join(f"{i['image']}: {i['rows']} записей; JSON/XLSX/ODT сформированы" for i,_,_ in load_findings(REPORTS))))
    analysis = read(ROOT / "docs/analysis.md")
    cause = analysis.split("| Параметр |", 1)[1].split("## Сценарии CR и DL", 1)[0].strip()
    point(5, command("cat docker-compose.yml\ncat vulnerable-app.yml\ncat app/requirements.txt",
                     "Я прочитал исходные настройки и зависимости, сопоставил их с WARN и найденными версиями пакетов.",
                     "| Параметр |" + cause,
                     "Причины — расширенные права, опасные mounts, общие namespaces, секреты в конфигурации "
                     "и устаревшие пакеты. Наличие CVE не доказывает достижимость уязвимой функции."))
    bt, before, bm = cis("before.log")
    point(6, command("grep -E 'privileged|socket|sshd|host' audit_reports/cis16/before.log",
                     "grep -E отбирает строки журнала по нескольким шаблонам. Я использовал их как основание для сценариев.",
                     block("\n".join(line for line in bt.splitlines() if line.startswith("[WARN]") and re.search("privileged|socket|sshd|host", line, re.I))[:7000]),
                     "После первичного доступа к контейнеру опасные mounts и Docker socket могут позволить читать "
                     "данные или управлять хостом. Доступный SSH со слабым паролем создаёт возможную точку входа. "
                     "Без лимитов возможен отказ из-за исчерпания ресурсов. Первичный взлом и эксплуатацию CVE "
                     "я не выполнял; сценарии условные. Слабый пароль не доказывает SQL injection."))
    risk = analysis.split("## Сценарии CR и DL", 1)[1].split("## Как установить происхождение", 1)[0]
    risk = risk.replace("Заполнить после проверки пакета, версии, функции и доступного пути атаки", "Зависит от достижимости функции; проверка эксплуатацией не выполнялась")
    point(7, command("cat hardened/docker-compose.yml\ncat hardened/vulnerable-app.yml",
                     "Я предложил два исправленных YAML: убрал опасные mounts и привилегии, разделил сети, "
                     "ограничил ресурсы. Пароль БД передаётся файлом secret; ненужные ключи удалены.")
          + "\n\n" + risk + "\n\n" + sections[8] + "\n\n" + body(9))
    format_intro = sections[6].split("## Разбор выбранных CVE", 1)[0].strip()
    concise = table(["Находка", "Условия и вывод для стенда", "Мера"], [
        ["Flask / CVE-2023-30861", "Нужны постоянные сессии и кеширующий прокси с соответствующим поведением. В учебном коде и Nginx эти условия не реализованы.", "Обновить Flask; исправления данной CVE — 2.2.5/2.3.2 для соответствующих веток."],
        ["Werkzeug / CVE-2024-34069", "Отладчик, контролируемый атакующим домен, взаимодействие разработчика и PIN. Исправленный стенд запускает Gunicorn с DEBUG=false.", "Согласованно обновить Flask/Werkzeug; исправление этой CVE — 3.0.3."],
        ["urllib3 / CVE-2025-66418", "Истощение CPU/RAM при декодировании ответа недоверенного HTTP-сервера. Исходящих HTTP-запросов в учебном app.py нет.", "Обновить совместимый набор requests/urllib3; для данной CVE исправление 2.6.0."],
        ["jaraco.context / CVE-2026-23949", "Обработка вредоносного tar через уязвимую функцию; достижимость в приложении не установлена.", "Обновить базу и компоненты, включая встроенные копии setuptools; исправление 6.1.0."],
        ["wheel / CVE-2026-24049", "Изменение прав файлов при unpack вредоносного wheel; обычный HTTP-запрос этот путь не доказывает.", "Обновить инструменты/базу; исправление 0.46.2, исключить ненужное сборочное ПО из рабочего образа."],
        ["Go stdlib / CVE-2025-68121", "Находка gobinary в образе PostgreSQL. Нужны TLS session resumption и изменение доверенных CA. Не доказана CVE TLS самого сервера PostgreSQL.", "Установить Target бинарника; обновить образ или пересобрать компонент. Для Go 1.24 исправление 1.24.13."],
        ["libxml2 / CVE-2026-11979", "Проблема xmlcatalog --shell с длинным вводом. Доступность утилиты атакующему в стенде не подтверждена; сопровождающие оспаривают статус security issue.", "Проверить применимость; обновить пакет/образ. Trivy указал Alpine 2.13.9-r5."],
        ["Старый образ Bench", "Три CRITICAL-записи — две CVE в libseccomp и musl/musl-utils внутри образа аудитора.", "Итоговый CIS выполнен исходниками Bench 1.6.0 на хосте."]])
    point(8, command("python3 scripts/verify_report_formats.py",
                     "Я программно прочитал XLSX/ODT, сверил строки и ID с JSON. Затем разобрал версии, "
                     "условия эксплуатации и меры; ручной просмотр в LibreOffice не заявляю.")
          + "\n\n" + format_intro + "\n\n" + concise
          + "\n\nПодробный разбор с первичными источниками сохранён в "
          "[docs/cve-analysis.md](https://github.com/SkyFall-77/lab06/blob/develop/docs/cve-analysis.md). "
          "Исправление конкретной CVE не означает отсутствия других проблем в этой версии.")
    point(9, command("python3 scripts/finalize_report.py\npython3 scripts/publish_lab.py",
                     "Я подготовил Markdown-отчёт. Генератор читает сохранённые результаты. publish_lab.py создаёт "
                     "либо обновляет secret gist через GitHub CLI API и оформляет PR; затем записывает фактическую ссылку в этот пункт."))
    statepath = ROOT / "docs/submission.json"
    state = json.loads(read(statepath)) if statepath.exists() else {}
    status = "Отчёт gist: " + state["gist_url"] if state.get("gist_url") else "Отчёт подготовлен локально. Публикация gist пока не подтверждена."
    chunks.append("<!-- GIST_STATUS_BEGIN -->\n" + status + "\n<!-- GIST_STATUS_END -->")
    point(10, command("bash scripts/cleanup_lab.sh\ndeactivate\npython3 scripts/complete_cleanup_report.py --docker-prune",
                      "cleanup_lab.sh выполняет down для четырёх проектов без -v. deactivate выходит из venv. "
                      "complete_cleanup_report.py удаляет только venv этого проекта с pyvenv.cfg. "
                      "--docker-prune выполняет docker system prune -f из задания: общая очистка остановленных "
                      "контейнеров, неиспользуемых сетей, dangling-образов и кеша сборки, включая другие проекты. "
                      "Volumes без специального флага не удаляет."))
    chunks.append("<!-- CLEANUP_STATUS_BEGIN -->\nУдаление venv и общий prune пока не подтверждены. "
                  "Этот блок обновляется фактическими результатами complete_cleanup_report.py.\n<!-- CLEANUP_STATUS_END -->")
    chunks.append(block(read(REPORTS / "text/cleanup.txt")))
    point(11, command("trivy image --image-src docker --scanners vuln --format json "
                      "--output audit_reports/json/lab06-app_baseline.json lab06-app:baseline",
                      "Эту форму команды audit.sh применял к образам стендов. --image-src docker выбирает локальный "
                      "Docker, --scanners vuln включает CVE, --format json задаёт формат, --output — файл. "
                      "HIGH/CRITICAL ниже отобраны из сохранённого полного JSON, отдельный запуск с --severity не заявляю.")
          + "\n\n" + sections[5])
    layers=[]
    for item,_,rows in load_findings(REPORTS):
        if item["image"] in ("lab06-app:baseline", "python:3.11-alpine"):
            for result,v in rows:
                if v.get("VulnerabilityID") in ("CVE-2023-30861","CVE-2024-34069","CVE-2025-66418","CVE-2026-23949"):
                    layers.append([item["image"],v.get("PkgName"),v.get("InstalledVersion"),(v.get("Layer") or {}).get("DiffID")])
    point(12, command("cat app/Dockerfile\ncat app/requirements.txt\n"
                      "cat audit_reports/json/lab06-app_baseline.json\ncat audit_reports/json/python_3.11-alpine.json",
                      "Я сопоставил Layer.DiffID, пакет и версию между базой и приложением, затем проверил Dockerfile.",
                      table(["Образ","Компонент","Версия","Layer.DiffID"],layers),
                      "Совпадающий слой jaraco.context в базе и приложении подтверждает общее происхождение по данным "
                      "Trivy. Слой Flask/Werkzeug/urllib3 согласуется с RUN pip install -r requirements.txt. "
                      "Для компонентов сторонних образов без доказательств происхождение не утверждаю. "
                      "Унаследованные компоненты исправляются обновлением базы, добавленные — обновлением зависимостей. "
                      "Пиннинг digest повышает воспроизводимость, multi-stage уменьшает состав рабочего образа; "
                      "они не гарантируют устранения CVE. После обновления нужны проверка совместимости, сборка и Trivy."))
    point(13, command("cat audit_reports/cis16/after.log\ncat audit_reports/after/summary.json",
                      "Я сопоставил конфигурационный аудит с результатами поиска известных CVE в образах.")
          + "\n\n" + sections[10])
    result="\n\n".join(chunks)+"\n"
    if re.findall(r"^## (\d+)\. ",result,re.M)!=[str(i) for i in range(1,14)]:
        raise ValueError("Нарушена структура пунктов 1–13")
    path.write_text(result)
    print("Final structure: 13 numbered assignment points; command/explanation/results")


if __name__ == "__main__": main()
