#!/usr/bin/env python3
"""Публикует готовый отчёт, ветки и PR. Не объединяет PR."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPO = "SkyFall-77/lab06"


def run(args, capture=False, check=True):
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=capture)
    if check and result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args[:4])}\n{result.stderr if capture else ''}")
    return result


def api(method, endpoint, body):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "request.json"
        path.write_text(json.dumps(body, ensure_ascii=False))
        result = run(["gh", "api", "--method", method, endpoint, "--input", str(path)], capture=True)
        return json.loads(result.stdout)


def main():
    report_path = ROOT / "lab06_report.md"
    report = report_path.read_text()
    if ("## Вывод" not in report and "## 13. " not in report) or "TODO" in report:
        raise RuntimeError("Сначала сформируйте и проверьте финальный lab06_report.md")
    if "Удаление venv и общий prune пока не подтверждены" in report:
        raise RuntimeError("Сначала завершите пункт 10: deactivate, затем python3 scripts/complete_cleanup_report.py")
    branch = run(["git", "branch", "--show-current"], capture=True).stdout.strip()
    if branch != "develop":
        raise RuntimeError(f"Нужна ветка develop, текущая ветка: {branch}")
    run(["git", "show-ref", "--verify", "refs/heads/main"], capture=True)
    managed = {"audit.sh", "scripts", "docs", "hardened", "config", "app", "db", "upstream", ".github",
               "README.md", "README_COMPLETION.md", "README_REPORT_POINTS.md", "lab06_report.md", ".gitignore", ".dockerignore"}
    staged = run(["git", "diff", "--cached", "--name-only", "-z"], capture=True).stdout.split("\0")
    if any(path and path.split("/", 1)[0] not in managed for path in staged):
        raise RuntimeError("В индексе Git есть посторонние файлы; сначала проверьте git diff --cached --stat")
    run(["gh", "auth", "status"])
    account = run(["gh", "api", "user", "--jq", ".login"], capture=True).stdout.strip()
    if account.lower() != "skyfall-77":
        raise RuntimeError(f"Активный аккаунт {account}; ожидается SkyFall-77")
    remote = run(["git", "remote", "get-url", "origin"], capture=True, check=False)
    if remote.returncode == 0:
        normalized = remote.stdout.strip().lower().removesuffix(".git")
        expected = {f"git@github.com:{REPO.lower()}", f"https://github.com/{REPO.lower()}",
                    f"ssh://git@github.com/{REPO.lower()}"}
        if normalized not in expected:
            raise RuntimeError("origin указывает на другой репозиторий; публикация остановлена")
    else:
        exists = run(["gh", "repo", "view", REPO, "--json", "nameWithOwner"], capture=True, check=False)
        if exists.returncode == 0:
            run(["git", "remote", "add", "origin", f"git@github.com:{REPO}.git"])
        else:
            run(["gh", "repo", "create", REPO, "--public", "--source=.", "--remote=origin"])

    state_path = ROOT / "docs/submission.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    payload = {"description": "Лабораторная №6 — Docker CIS Benchmark и Trivy — Никита Акиньшин",
               "public": False, "files": {"lab06_report.md": {"content": report}}}
    if state.get("gist_id"):
        if not re.fullmatch(r"[0-9a-f]+", state["gist_id"]):
            raise RuntimeError("Некорректный gist_id в docs/submission.json")
        gist = api("PATCH", "gists/" + state["gist_id"], {"files": payload["files"]})
    else:
        gist = api("POST", "gists", payload)
    state.update({"gist_id": gist["id"], "gist_url": gist["html_url"], "repository": f"https://github.com/{REPO}"})
    # Сохраняем ID сразу после успешного create: повторный запуск обновит тот же gist.
    state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    if "<!-- GIST_STATUS_BEGIN -->" in report:
        report = re.sub(r"<!-- GIST_STATUS_BEGIN -->.*?<!-- GIST_STATUS_END -->",
                        lambda match: "<!-- GIST_STATUS_BEGIN -->\nЯ опубликовал отчёт в secret gist: " + gist["html_url"] + "\n<!-- GIST_STATUS_END -->",
                        report, flags=re.S)
        report_path.write_text(report)
        # Повторный PATCH добавляет в сам gist фактическую ссылку на него.
        api("PATCH", "gists/" + gist["id"], {"files": {"lab06_report.md": {"content": report}}})
    readme = ROOT / "README.md"
    original = readme.read_text()
    original = original.split("\n<!-- lab06-submission -->", 1)[0].rstrip()
    readme.write_text(original + "\n\n<!-- lab06-submission -->\n## Сдача лабораторной\n\n"
                      f"Отчёт: {gist['html_url']}\n\nPR: https://github.com/{REPO}/pulls\n"
                      "\nРабота принимается после approve преподавателя.\n")
    paths = ["audit.sh", "scripts", "docs", "hardened", "config", "app", "db", "upstream", ".github",
             "README.md", "README_COMPLETION.md", "README_REPORT_POINTS.md", "lab06_report.md", ".gitignore", ".dockerignore"]
    paths = [path for path in paths if (ROOT / path).exists()]
    run(["git", "add", "--"] + paths)
    diff = run(["git", "diff", "--cached", "--quiet"], capture=True, check=False)
    if diff.returncode == 1:
        run(["git", "commit", "-S", "-m", "Finalize lab06 CIS comparison, CVE analysis and report"])
    elif diff.returncode != 0:
        raise RuntimeError("Не удалось проверить подготовленные изменения Git")
    run(["git", "push", "-u", "origin", "main"])
    run(["git", "push", "-u", "origin", "develop"])
    existing = json.loads(run(["gh", "pr", "list", "--repo", REPO, "--state", "open", "--base", "main",
                               "--head", "develop", "--json", "url"], capture=True).stdout)
    body = ("Проверены два учебных стенда Docker и предложены исправленные Compose-конфигурации.\n\n"
            "Сравнение выполнено одинаковым Bench 1.6.0; фактические показатели и оставшиеся замечания "
            "приведены в отчёте. Добавлены анализ CVE и сопоставление JSON/XLSX/ODT.\n\n"
            f"Отчёт gist: {gist['html_url']}\n\n"
            "CVE в неизменённых образах не объявляются устранёнными.\n")
    with tempfile.TemporaryDirectory() as directory:
        body_path = Path(directory) / "pr.md"
        body_path.write_text(body)
        if existing:
            pr_url = existing[0]["url"]
            run(["gh", "pr", "edit", pr_url, "--repo", REPO, "--body-file", str(body_path)])
        else:
            pr_url = run(["gh", "pr", "create", "--repo", REPO, "--base", "main", "--head", "develop",
                          "--title", "Лабораторная №6 — Docker CIS Benchmark и Trivy", "--body-file", str(body_path)],
                         capture=True).stdout.strip()
    print("\nРепозиторий:", state["repository"])
    print("Отчёт gist:", state["gist_url"])
    print("Pull request:", pr_url)
    print("Merge не выполнен. Approve выполняет преподаватель.")


if __name__ == "__main__":
    main()
