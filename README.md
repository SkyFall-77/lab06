# Лабораторная №6 — Docker CIS Benchmark и Trivy

Никита Акиньшин · ИУ10-96 · SkyFall-77

Задание: https://course.geminishkv.tech/labs/basic/lab06/

Формат работы: пункт задания → команды → назначение флагов → реальный вывод → объяснение от первого лица. Итоговый отчёт — secret gist, реализация — develop → PR → approve преподавателя.

Архив содержит подготовленные исходники. Проверка стендов Docker в Kali и разбор полученных CVE ещё предстоят. Работать нужно в отдельной учебной Kali VM: второй стенд намеренно получает доступ к её корню и Docker socket.

## Подготовка Kali

Docker и Compose уже были установлены в лабораторной №5. Проверьте их перед обновлением пакетов:

```bash
sudo docker version
sudo docker compose version
gh auth status
```

Если Docker недоступен: `sudo systemctl start docker`. Для Kali используются пакеты `docker.io docker-compose docker-buildx`, как в предыдущей работе; команда `docker compose` должна показывать v2.

Установите инструменты и Trivy из подписанного репозитория Aqua:

```bash
sudo apt update
sudo apt install -y ca-certificates curl gnupg python3-venv unzip git gh
curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key -o /tmp/lab06-trivy.asc
gpg --batch --yes --dearmor -o /tmp/lab06-trivy.gpg /tmp/lab06-trivy.asc
sudo install -m 0644 /tmp/lab06-trivy.gpg /usr/share/keyrings/trivy.gpg
echo 'deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main' | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt update
sudo apt install -y trivy
trivy --version
sudo docker pull docker/docker-bench-security:latest
sudo docker pull python:3.11-alpine
```

`-f` у curl возвращает ошибку для неуспешного HTTP, `-L` следует редиректам, `-o` сохраняет файл. `gpg --dearmor` преобразует ключ для apt; `signed-by` ограничивает ключ этим репозиторием. `install -m 0644` задаёт права файла. При любой ошибке установки исправьте её до запуска аудита.

## Распаковка и Git

Сохраните архив в Downloads. Если каталог lab06 уже существует, сначала сохраните его содержимое и распакуйте в другой каталог; не перезаписывайте старую работу.

```bash
mkdir -p ~/appsec
unzip ~/Downloads/lab06_ready.zip -d ~/appsec
cd ~/appsec/lab06
git init -b main
git add LICENSE.md NOTICE.md UPSTREAM.md CODE_OF_CONDUCT.md CONTRIBUTING.md SECURITY.md .gitignore .dockerignore
git commit -S -m "chore: initialize lab06 repository"
git switch -c develop
git add upstream app db config docker-compose.yml vulnerable-app.yml docs/changes.md
git commit -S -m "feat: prepare runnable lab06 audit targets"
```

`-b main` задаёт начальную ветку; `-S` подписывает коммит настроенным GPG-ключом. Если подпись не работает, исправьте настройку из лабы №1; не отключайте её. `git switch -c` создаёт ветку develop. Оставшиеся файлы добавляются после проверки.

## Запуск исходных стендов

```bash
cd ~/appsec/lab06
mkdir -p audit_reports/text
sudo docker compose -p lab06 config --quiet
sudo docker compose -p lab06 up --build -d
sudo docker compose -p lab06-vuln -f vulnerable-app.yml config --quiet
sudo docker compose -p lab06-vuln -f vulnerable-app.yml up -d
sudo docker compose -p lab06 ps -a | tee audit_reports/text/baseline-status.txt
sudo docker compose -p lab06-vuln -f vulnerable-app.yml ps -a | tee audit_reports/text/vuln-status.txt
curl --fail --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:8080/health
curl --fail http://127.0.0.1:8081/health
sudo docker compose -p lab06 exec -T insecure-db psql -U vulnuser -d vulnapp -c 'SELECT * FROM lab_demo;'
```

`-p` разделяет проекты; `-f` выбирает второй Compose; `--build` собирает приложение; `-d` запускает в фоне; `ps -a` показывает также завершившиеся сервисы. `config --quiet` проверяет Compose без вывода environment. `exec -T` отключает TTY для текстового вывода. Статус Up не заменяет проверку HTTP и SQL. Debug-shell может устанавливать OpenSSH дольше других сервисов: при ошибке смотрите его logs. Порты: 8080/8081 — Nginx, 5001 — приложение, 5433 — БД, 2222 — учебный SSH.

Для диагностики:

```bash
sudo docker compose -p lab06 logs --no-color --tail 80
sudo docker compose -p lab06-vuln -f vulnerable-app.yml logs --no-color --tail 80
```

Приложение не обращается к PostgreSQL: работоспособность БД проверяется отдельным SELECT. В docs/changes.md перечислены все отличия от файлов преподавателя.

## Аудит и конвертация

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install openpyxl odfpy
chmod +x audit.sh
sudo env "PATH=$PATH" ./audit.sh
```

Последняя команда сохраняет PATH с Python из venv; Docker запускается с правами sudo. Скрипт проверяет Trivy и библиотеки до аудита. Отчёты: `audit_reports/json`, `text`, `xlsx`, `odt`; сводка — `summary.json`. Сканируются образы обоих Compose, базовый Python и образ аудитора. Docker Bench проверяет весь хост; другие контейнеры могут влиять на вывод.

Проверьте созданные файлы и сообщения об ошибках:

```bash
find audit_reports -maxdepth 2 -type f -printf '%p %s bytes\n'
cat audit_reports/summary.json
rg '\[WARN\]|ERROR|Error connecting' audit_reports/text/docker-bench-security-cis.txt
```

Если `rg` не установлен, используйте `grep -E`. При ошибке Docker API аудитора сохраните сообщение; не выдавайте его за успешный аудит. Сетевые ошибки Trivy требуют повторного сканирования. Нулевое число CVE допустимо только в валидном отчёте после успешной команды.

Для просмотра XLSX и ODT используйте LibreOffice. Каждую выбранную находку разберите по полям пакета, версии, severity и DiffID; сравните с JSON. Шаблон анализа — docs/analysis.md. Отдельный вывод HIGH/CRITICAL для выбранного образа:

```bash
sudo trivy image --image-src docker --scanners vuln --severity HIGH,CRITICAL lab06-app:baseline
sudo docker image inspect lab06-app:baseline --format '{{json .RootFS.Layers}}'
sudo docker history --no-trunc lab06-app:baseline
```

При необходимости дополнительно сканируйте образ лабораторной №5: `sudo trivy image --image-src docker --scanners vuln hello-appsec-world:optimized`. Для него не нужно запускать ARM64-образ преподавателя.

## Исправления и повторная проверка

Сначала сохраните результаты исходного аудита, затем остановите оба уязвимых проекта: иначе они продолжат влиять на повторный CIS.

```bash
sudo docker compose -p lab06-vuln -f vulnerable-app.yml down
sudo docker compose -p lab06 down
python3 scripts/create-secret.py
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml config --quiet
sudo docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml config --quiet
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml up -d
sudo docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml up -d
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml ps -a
curl --fail --retry 10 --retry-connrefused --retry-delay 2 http://127.0.0.1:8082/health
curl --fail http://127.0.0.1:8083/
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml exec -T db psql -U vulnuser -d vulnapp -c 'SELECT * FROM lab_demo;'
sudo env "PATH=$PATH" ./audit.sh after
```

Повторные отчёты находятся в audit_reports/after. Сравните ограничения через `docker inspect` с фильтром формата, не публикуя полный environment. Для приложения:

```bash
container_id=$(sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml ps -q app)
sudo docker inspect "$container_id" --format 'User={{.Config.User}} Privileged={{.HostConfig.Privileged}} ReadOnly={{.HostConfig.ReadonlyRootfs}} Memory={{.HostConfig.Memory}} NanoCpus={{.HostConfig.NanoCpus}} Pids={{.HostConfig.PidsLimit}} CapDrop={{json .HostConfig.CapDrop}} SecurityOpt={{json .HostConfig.SecurityOpt}}'
```

Это исправление конфигурации. Устаревшие зависимости остались в том же образе, поэтому их CVE требуют отдельного обновления requirements/base image, новой сборки и повторного сканирования. Запишите ограничение в отчёт.

## Отчёт и сдача

```bash
python scripts/make_report.py
nano lab06_report.md
```

Скрипт создаёт черновик с фактическим CIS, версиями, статистикой Trivy и примерами CVE. Он не перезаписывает существующий отчёт. Заполните все TODO: статусы стендов, анализ минимум нескольких значимых находок, происхождение слоёв, оба исправленных YAML, сравнение до/после и выводы. Перенесите docs/analysis.md в gist, чтобы преподавателю был доступен сам анализ. Не пишите о проверках, которые ещё не выполнены. Формат — первое лицо, команда, назначение флагов, текстовый вывод.

После завершения работы сохраните отчёты локально, остановите проекты и удалите venv:

```bash
sudo docker compose -p lab06-vuln -f vulnerable-app.yml down
sudo docker compose -p lab06 down
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml down
sudo docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml down
deactivate
rm -rf -- venv
```

Общий `docker system prune -f` из задания затрагивает неиспользуемые ресурсы всех лабораторных. Для этой работы достаточно удалить ресурсы её проектов. Если VM используется только для этой лабы и общий prune нужен по заданию, выполните его отдельно после сохранения результатов. `down -v` удалит данные соответствующей учебной БД; используйте только когда они больше не нужны.

Проверьте отсутствие TODO и реальных секретов в готовом отчёте, затем сохраните оставшиеся файлы подписанным коммитом:

```bash
git add audit.sh scripts hardened docs .github README.md lab06_report.md
git commit -S -m "feat: add CIS audit, Trivy reports and runtime hardening"
gh repo create SkyFall-77/lab06 --public --source=. --remote=origin
git push -u origin main
git push -u origin develop
gh gist create lab06_report.md --desc 'Лабораторная работа №6 — Docker CIS Benchmark и Trivy — Никита Акиньшин'
```

Если репозиторий уже существует, не запускайте повторное создание: свяжите текущую работу с нужным репозиторием после проверки его содержимого. Gist без `--public` будет secret. Ссылку из вывода добавьте в README и описание PR. `audit_reports/` исключён из Git: для примеров скопируйте выбранный обезличенный текст в отчёт, полный каталог сохраните отдельно.

Создайте текст PR без подстановки команд:

```bash
cat > /tmp/lab06-pr.md <<'LAB06_PR_BODY'
Лабораторная №6: аудит Docker по CIS Benchmark и сканирование образов Trivy.

Добавлены стенды, конвертация JSON в XLSX/ODT и исправленные Compose-конфигурации.

Отчёт gist: ВСТАВИТЬ_ССЫЛКУ
Проверки: ВСТАВИТЬ_ФАКТИЧЕСКИЙ_РЕЗУЛЬТАТ
LAB06_PR_BODY
nano /tmp/lab06-pr.md
gh pr create --repo SkyFall-77/lab06 --base main --head develop --title 'Лабораторная №6 — Docker CIS Benchmark и Trivy' --body-file /tmp/lab06-pr.md
```

Не выполняйте merge самостоятельно: принятие работы подтверждает преподаватель.

<!-- lab06-submission -->
## Сдача лабораторной

Отчёт: https://gist.github.com/SkyFall-77/946d014e93317509fe35c24bd96774f6

PR: https://github.com/SkyFall-77/lab06/pulls

Работа принимается после approve преподавателя.
