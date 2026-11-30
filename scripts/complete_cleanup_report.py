#!/usr/bin/env python3
"""Завершает пункт 10 и обновляет отчёт только после фактических действий."""
import argparse
from datetime import datetime
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--docker-prune',action='store_true',help='Выполнить общий docker system prune -f из задания')
    args=parser.parse_args()
    report=ROOT/'lab06_report.md'
    text=report.read_text()
    if '<!-- CLEANUP_STATUS_BEGIN -->' not in text: raise RuntimeError('Сначала сформируйте отчёт новой версией finalize_report.py')
    venv=ROOT/'venv'
    if Path(sys.prefix).resolve()==venv.resolve(): raise RuntimeError('Сначала выполните deactivate, затем запустите системный python3')
    if venv.is_symlink(): raise RuntimeError('venv является ссылкой; автоматическое удаление остановлено')
    if venv.exists():
        if not (venv/'pyvenv.cfg').is_file(): raise RuntimeError('В каталоге venv нет pyvenv.cfg; удаление остановлено')
        shutil.rmtree(venv)
    if venv.exists(): raise RuntimeError('Каталог venv остался после удаления')
    lines=['Дата проверки: '+datetime.now().astimezone().isoformat(), 'venv: каталог отсутствует после шага очистки.']
    if args.docker_prune:
        result=subprocess.run(['sudo','docker','system','prune','-f'],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        print(result.stdout)
        (ROOT/'audit_reports/text/system-prune.txt').write_text(result.stdout)
        if result.returncode: raise RuntimeError('docker system prune завершился ошибкой; успешная очистка в отчёт не записана')
        lines+=['docker system prune -f: выполнен успешно.',result.stdout.strip()]
    else:
        lines+=['Общий docker system prune -f в этом шаге не выполнял, чтобы сохранить ресурсы других лабораторных.',
                'Использована только целевая очистка проектов. Это явно отмеченное отступление от примера команды пункта 10.']
    status='\n'.join(lines)
    text=re.sub(r'<!-- CLEANUP_STATUS_BEGIN -->.*?<!-- CLEANUP_STATUS_END -->',
                lambda m:'<!-- CLEANUP_STATUS_BEGIN -->\n```text\n'+status+'\n```\n<!-- CLEANUP_STATUS_END -->',text,flags=re.S)
    report.write_text(text)
    print(status)
    print('Пункт 10 обновлён в',report)


if __name__=='__main__': main()
