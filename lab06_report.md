# Лабораторная работа №6 — Docker CIS Benchmark и Trivy

**Автор:** Никита Акиньшин  
**Группа:** ИУ10-96  
**GitHub:** SkyFall-77  
**Дата формирования:** 2026-12-01

**Задание:** https://course.geminishkv.tech/labs/basic/lab06/

**Репозиторий:** https://github.com/SkyFall-77/lab06 — адрес для публикации; доступность проверяется при сдаче.

## 1. Установка Docker Engine, Compose, Trivy и образа docker-bench-security

**Команды:**

```bash
sudo apt install trivy
sudo docker pull docker/docker-bench-security:latest
sudo docker version
sudo docker compose version
trivy --version
```

**Объяснение:** Docker и Compose уже были установлены в лабораторной №5. Я установил Trivy пакетом Kali, а docker pull загрузил образ аудитора. version/--version выводят версии инструментов.

**Вывод / результаты:**

```text
2026-11-30T22:33:38+00:00
Linux 6.16.8+kali-amd64 x86_64 GNU/Linux
Client:
 Version:           28.5.2+dfsg4
 API version:       1.51
 Go version:        go1.26.5
 Git commit:        9cc6dea35e9a963f281434761c656fba4ac43aed
 Built:             Tue Aug 11 15:35:37 2026
 OS/Arch:           linux/amd64
 Context:           default

Server:
 Engine:
  Version:          28.5.2+dfsg4
  API version:      1.51 (minimum version 1.24)
  Go version:       go1.27.1
  Git commit:       3ef3c07c883be49a2e8097bcf6d2952fce1d70eb
  Built:            Tue Sep 15 11:02:57 2026
  OS/Arch:          linux/amd64
  Experimental:     false
 containerd:
  Version:          2.1.9+unknown
  GitCommit:        
 runc:
  Version:          1.3.6+ds1
  GitCommit:        1.3.6+ds1-1
 docker-init:
  Version:          0.19.0
  GitCommit:        
Docker Compose version 2.40.3-3
Version: dev
```

**Разбор вывода:** CLI и сервер Docker доступны. Docker повторно не переустанавливал. Ограничение старого образа аудитора исправил запуском исходников Bench 1.6.0; это описано в пункте 4.

## 2. Проверка Docker и разрешение выполнения audit.sh

**Команды:**

```bash
sudo docker version
sudo docker compose version
chmod +x audit.sh
test -x audit.sh && echo 'audit.sh: executable'
```

**Объяснение:** Я проверил Docker и разрешил запуск audit.sh. chmod +x добавляет право исполнения, test -x проверяет его. Версии CLI/Server приведены в пункте 1.

**Вывод / результаты:**

```text
audit.sh: executable
```

**Разбор вывода:** Состояние права исполнения определено генератором по текущему файлу. Работа Docker также подтверждается фактическими запусками контейнеров.

## 3. Развёртывание уязвимого приложения отдельными стендами

**Команды:**

```bash
sudo docker compose -p lab06 config --quiet
sudo docker compose -p lab06 up --build -d
sudo docker compose -p lab06-vuln -f vulnerable-app.yml up -d
sudo docker compose -p lab06 ps -a
sudo docker compose -p lab06-vuln -f vulnerable-app.yml ps -a
```

**Объяснение:** -p задаёт отдельный проект, -f выбирает YAML, --build собирает приложение, -d запускает в фоне. ps -a показывает также завершившиеся сервисы, config --quiet проверяет настройки.

**Вывод / результаты:**

```text
NAME                     IMAGE                COMMAND                  SERVICE          CREATED          STATUS          PORTS
lab06-app-1              lab06-app:baseline   "python app.py"          app              13 seconds ago   Up 12 seconds   0.0.0.0:5001->5000/tcp, [::]:5001->5000/tcp
lab06-insecure-db-1      postgres:16-alpine   "docker-entrypoint.s…"   insecure-db      13 seconds ago   Up 12 seconds   0.0.0.0:5433->5432/tcp, [::]:5433->5432/tcp
lab06-vulnerable-web-1   nginx:alpine         "/docker-entrypoint.…"   vulnerable-web   13 seconds ago   Up 11 seconds   80/tcp, 0.0.0.0:8080->8080/tcp, [::]:8080->8080/tcp
```

```text
NAME                          IMAGE           COMMAND                  SERVICE          CREATED        STATUS                  PORTS
lab06-vuln-debug-shell-1      alpine:latest   "/bin/sh -c 'apk add…"   debug-shell      1 second ago   Up Less than a second   
lab06-vuln-vulnerable-web-1   nginx:latest    "/docker-entrypoint.…"   vulnerable-web   1 second ago   Up Less than a second
```

**Разбор вывода:** Проекты разделены, чтобы сервисы с одинаковыми именами не пересоздавались. Для запуска я добавил отсутствовавшие app/app.py и db/init.sql и исправил nginx.conf; исходные файлы сохранены в upstream/.

## 4. Запуск audit.sh из venv и анализ вывода и конвертации

**Команды:**

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install openpyxl odfpy
sudo env "PATH=$PATH" ./audit.sh
```

**Объяснение:** venv изолирует библиотеки, source активирует окружение, pip устанавливает openpyxl/odfpy. env сохраняет PATH с Python из venv при sudo. Скрипт выполняет аудит, Trivy и конвертацию.

Первый запуск готового docker/docker-bench-security:latest использовал устаревший Bench 1.3.4 с CIS 1.1.0 и выдал ошибку разбора версии Docker. Для итогового сравнения я использовал одинаковые исходники Bench 1.6.0, запускаемые на хосте. Старые оценки по 105 проверкам не смешиваю с итоговыми результатами. [Официальная инструкция](https://github.com/docker/docker-bench-security) предупреждает об устаревшем готовом образе и описывает запуск на хосте.

**Команды:**

```bash
cd ~/appsec/lab06/.tools/docker-bench-security-cis16
sudo sh docker-bench-security.sh -b -l "$HOME/appsec/lab06/audit_reports/cis16/before.log"
# after.log получен той же командой на исправленных стендах
```

**Объяснение и разбор вывода:** Я проверил два состояния одной версией аудитора. -b отключает цвет, -l задаёт файл журнала. Docker Bench проверяет весь хост; упоминания других лабораторных рассматриваю отдельно. PASS для неиспользуемого Swarm не является проверкой действующего Swarm-кластера.

| Показатель | Исходный стенд | Исправленный стенд |
| --- | --- | --- |
| Checks | 117 | 117 |
| Score | -9 | 25 |

Я сопоставил одинаковые номера проверок: 17 перешли из WARN в PASS. Score не трактую как процент соответствия.

| CIS ID | До | После | Проверка |
| --- | --- | --- | --- |
| 4.1 | WARN | PASS | Ensure that a user for the container has been created (Automated) |
| 5.2 | WARN | PASS | Ensure that, if applicable, an AppArmor Profile is enabled (Automated) |
| 5.3 | WARN | PASS | Ensure that, if applicable, SELinux security options are set (Automated) |
| 5.4 | WARN | PASS | Ensure that Linux kernel capabilities are restricted within containers (Automated) |
| 5.5 | WARN | PASS | Ensure that privileged containers are not used (Automated) |
| 5.6 | WARN | PASS | Ensure sensitive host system directories are not mounted on containers (Automated) |
| 5.7 | WARN | PASS | Ensure sshd is not run within containers (Automated) |
| 5.10 | WARN | PASS | Ensure that the host's network namespace is not shared (Automated) |
| 5.11 | WARN | PASS | Ensure that the memory usage for containers is limited (Automated) |
| 5.12 | WARN | PASS | Ensure that CPU priority is set appropriately on containers (Automated) |
| 5.13 | WARN | PASS | Ensure that the container's root filesystem is mounted as read only (Automated) |
| 5.14 | WARN | PASS | Ensure that incoming container traffic is bound to a specific host interface (Automated) |
| 5.16 | WARN | PASS | Ensure that the host's process namespace is not shared (Automated) |
| 5.22 | WARN | PASS | Ensure the default seccomp profile is not Disabled (Automated) |
| 5.26 | WARN | PASS | Ensure that the container is restricted from acquiring additional privileges (Automated) |
| 5.29 | WARN | PASS | Ensure that the PIDs cgroup limit is used (Automated) |
| 5.32 | WARN | PASS | Ensure that the Docker socket is not mounted inside any containers (Automated) |

### Оставшиеся WARN после исправления

```text
[WARN] 1.1.1 - Ensure a separate partition for containers has been created (Automated)
[WARN] 1.1.3 - Ensure auditing is configured for the Docker daemon (Automated)
[WARN] 1.1.4 - Ensure auditing is configured for Docker files and directories -/run/containerd (Automated)
[WARN] 1.1.5 - Ensure auditing is configured for Docker files and directories - /var/lib/docker (Automated)
[WARN] 1.1.6 - Ensure auditing is configured for Docker files and directories - /etc/docker (Automated)
[WARN] 1.1.7 - Ensure auditing is configured for Docker files and directories - docker.service (Automated)
[WARN] 1.1.9 - Ensure auditing is configured for Docker files and directories - docker.socket (Automated)
[WARN] 1.1.10 - Ensure auditing is configured for Docker files and directories - /etc/default/docker (Automated)
[WARN] 1.1.11 - Ensure auditing is configured for Dockerfiles and directories - /etc/docker/daemon.json (Automated)
[WARN] 1.1.12 - 1.1.12 Ensure auditing is configured for Dockerfiles and directories - /etc/containerd/config.toml (Automated)
[WARN] 1.1.14 - Ensure auditing is configured for Docker files and directories - /usr/bin/containerd (Automated)
[WARN] 1.1.17 - Ensure auditing is configured for Docker files and directories - /usr/bin/containerd-shim-runc-v2 (Automated)
[WARN] 1.1.18 - Ensure auditing is configured for Docker files and directories - /usr/bin/runc (Automated)
[WARN] 2.2 - Ensure network traffic is restricted between containers on the default bridge (Scored)
[WARN] 2.9 - Enable user namespace support (Scored)
[WARN] 2.12 - Ensure that authorization for Docker client commands is enabled (Scored)
[WARN] 2.13 - Ensure centralized and remote logging is configured (Scored)
[WARN] 2.14 - Ensure containers are restricted from acquiring new privileges (Scored)
[WARN] 2.15 - Ensure live restore is enabled (Scored)
[WARN] 2.16 - Ensure Userland Proxy is Disabled (Scored)
[WARN] 4.5 - Ensure Content trust for Docker is Enabled (Automated)
[WARN] 4.6 - Ensure that HEALTHCHECK instructions have been added to container images (Automated)
[WARN]      * No Healthcheck found: [lab06-app:baseline]
[WARN]      * No Healthcheck found: [lab05-server:latest]
[WARN]      * No Healthcheck found: [lab05-client:latest]
[WARN]      * No Healthcheck found: ad97164d07cb
[WARN]      * No Healthcheck found: c0806ad2ce32
[WARN]      * No Healthcheck found: [hello-appsec-world:latest hello-appsec-world:optimized skyfall7777/hello-appsec-world:lab05]
[WARN]      * No Healthcheck found: [hello-appsec-world:latest hello-appsec-world:optimized skyfall7777/hello-appsec-world:lab05]
[WARN]      * No Healthcheck found: [hello-appsec-world:latest hello-appsec-world:optimized skyfall7777/hello-appsec-world:lab05]
[WARN]      * No Healthcheck found: [nginx:latest]
[WARN]      * No Healthcheck found: [nginx:stable]
[WARN]      * No Healthcheck found: [nginx:alpine]
[WARN]      * No Healthcheck found: [hello-appsec-world:single]
[WARN]      * No Healthcheck found: [hello-appsec-world:multi-wheels hello-appsec-world:pillow]
[WARN]      * No Healthcheck found: [hello-appsec-world:multi-wheels hello-appsec-world:pillow]
[WARN]      * No Healthcheck found: [hello-appsec-world:pygame]
[WARN]      * No Healthcheck found: [hello-appsec-world:baseline]
[WARN]      * No Healthcheck found: [postgres:16-alpine]
[WARN]      * No Healthcheck found: [ubuntu:24.04]
[WARN]      * No Healthcheck found: [python:3.11-alpine]
[WARN]      * No Healthcheck found: [alpine:latest]
[WARN]      * No Healthcheck found: [bkimminich/juice-shop:latest]
[WARN]      * No Healthcheck found: [hello-world:latest]
[WARN]      * No Healthcheck found: [geminishkvdev/hello-appsec-world:latest]
[WARN] 5.9 - Ensure that only needed ports are open on the container (Manual)
[WARN]      * Port in use: 8083 in lab06-vuln-fixed-web-1
[WARN]      * Port in use: 8082 in lab06-fixed-web-1
[WARN] 5.27 - Ensure that container health is checked at runtime (Automated)
[WARN]       * Health check not set: lab06-vuln-fixed-web-1
[WARN]       * Health check not set: lab06-fixed-web-1
```

Настройки хоста (auditd, user namespace, журналирование и другие оставшиеся пункты) требуют отдельного решения. У двух Nginx отсутствуют runtime healthcheck; это остаётся замечанием. Успешные HTTP-запросы ниже проверяют текущую работоспособность, но не заменяют постоянный healthcheck.

```text
alpine:latest: 11 записей; JSON/XLSX/ODT сформированы
docker/docker-bench-security:latest: 3 записей; JSON/XLSX/ODT сформированы
lab06-app:baseline: 63 записей; JSON/XLSX/ODT сформированы
nginx:alpine: 16 записей; JSON/XLSX/ODT сформированы
nginx:latest: 465 записей; JSON/XLSX/ODT сформированы
postgres:16-alpine: 84 записей; JSON/XLSX/ODT сформированы
python:3.11-alpine: 42 записей; JSON/XLSX/ODT сформированы
```

## 5. Анализ уязвимостей и причин их возникновения

**Команды:**

```bash
cat docker-compose.yml
cat vulnerable-app.yml
cat app/requirements.txt
```

**Объяснение:** Я прочитал исходные настройки и зависимости, сопоставил их с WARN и найденными версиями пакетов.

**Вывод / результаты:**

| Параметр |Причина и последствия | Мера |
| --- | --- | --- |
| privileged: true, cap_add: ALL | Существенное расширение доступа к устройствам и операциям ядра; после компрометации процесса облегчает выход за границы контейнера | Убрать privileged и ALL; cap_drop: ALL, возвращать только необходимые права |
| /:/hostroot:rw | Прямой доступ к файлам хоста в пределах доступных прав; чтение данных и изменение конфигурации | Удалить монтирование корня, подключать только нужные каталоги с ro |
| docker.sock | Доступ к API Docker может позволить управлять контейнерами и получить контроль над хостом; ro у bind mount не делает API доступным только для чтения | Не передавать сокет приложению |
| network_mode: host | Нет отдельного сетевого namespace; доступны локальные сервисы хоста; выше риск конфликтов портов | Пользовательские bridge-сети, внутренняя сеть БД; публиковать только необходимые порты |
| pid: host | Видимость процессов хоста; взаимодействие с ними зависит от UID, capabilities и LSM | Отдельный PID namespace по умолчанию |
| apparmor/seccomp: unconfined | Сняты дополнительные ограничения операций процесса | Сохранить стандартные профили; добавлять узкие исключения по необходимости |
| user: 0:0 / отсутствие USER | Root внутри контейнера; это не равнозначно автоматическому root на хосте, но усиливает другие ошибки | Запускать рабочие процессы от непривилегированного пользователя |
| Учебные пароли и ключи в environment | Значения попадают в конфигурацию, историю Git и доступны субъектам с доступом к Docker API | Убрать ненужные секреты; нужные передавать файлами, ротировать опубликованные значения |
| DEBUG=true, Flask development server | Избыточная диагностика; потенциально опасный отладчик при доступности и выполнении условий доступа | DEBUG=false и производственный WSGI-сервер |
| SSH root с простым паролем | Если порт доступен, возможно угадывание пароля и вход в привилегированный контейнер | Удалить debug-shell из рабочего стенда |
| RW-каталог с кодом | Компрометированный процесс может изменить примонтированный код на хосте | Код внутри образа, read_only, временные данные отдельно |
| Порты БД и приложения на всех интерфейсах | Сервисы могут быть доступны вне VM в зависимости от её сети и firewall | Не публиковать БД, интерфейс управления привязать к 127.0.0.1 |
| Нет лимитов CPU/RAM/PID | Ошибка или атака может исчерпать ресурсы хоста | cpus, mem_limit, pids_limit и проверка фактических лимитов через inspect |
| autoindex on | При наличии доступных файлов раскрывается список содержимого каталога | autoindex off; закрыть ненужные URL |
| latest и изменяемые теги | Одна конфигурация в разные даты может получить разное содержимое | Фиксировать проверенный digest, обновлять контролируемо |
| Установка пакетов во время старта | Запуск зависит от сети и изменяемого репозитория, расширяет набор ПО | Собирать минимальный образ заранее |
| max-size без max-file | Ограничение отдельного файла не задаёт явную ограниченную политику хранения всех ротированных файлов | Задать max-size и max-file |

**Разбор вывода:** Причины — расширенные права, опасные mounts, общие namespaces, секреты в конфигурации и устаревшие пакеты. Наличие CVE не доказывает достижимость уязвимой функции.

## 6. Влияние уязвимостей и сценарии атак

**Команды:**

```bash
grep -E 'privileged|socket|sshd|host' audit_reports/cis16/before.log
```

**Объяснение:** grep -E отбирает строки журнала по нескольким шаблонам. Я использовал их как основание для сценариев.

**Вывод / результаты:**

```text
[WARN] 1.1.9 - Ensure auditing is configured for Docker files and directories - docker.socket (Automated)
[WARN] 5.5 - Ensure that privileged containers are not used (Automated)
[WARN]      * Container running in Privileged mode: lab06-vuln-debug-shell-1
[WARN]      * Container running in Privileged mode: lab06-vuln-vulnerable-web-1
[WARN] 5.6 - Ensure sensitive host system directories are not mounted on containers (Automated)
[WARN] 5.7 - Ensure sshd is not run within containers (Automated)
[WARN]      * Container running sshd: lab06-vuln-debug-shell-1
[WARN] 5.10 - Ensure that the host's network namespace is not shared (Automated)
[WARN]      * Container running with networking mode 'host': lab06-vuln-debug-shell-1
[WARN]      * Container running with networking mode 'host': lab06-vuln-vulnerable-web-1
[WARN] 5.14 - Ensure that incoming container traffic is bound to a specific host interface (Automated)
[WARN] 5.16 - Ensure that the host's process namespace is not shared (Automated)
[WARN]       * Host PID namespace being shared with: lab06-vuln-debug-shell-1
[WARN]       * Host PID namespace being shared with: lab06-vuln-vulnerable-web-1
[WARN] 5.32 - Ensure that the Docker socket is not mounted inside any containers (Automated)
[WARN]       * Docker socket shared: lab06-vuln-vulnerable-web-1
```

**Разбор вывода:** После первичного доступа к контейнеру опасные mounts и Docker socket могут позволить читать данные или управлять хостом. Доступный SSH со слабым паролем создаёт возможную точку входа. Без лимитов возможен отказ из-за исчерпания ресурсов. Первичный взлом и эксплуатацию CVE я не выполнял; сценарии условные. Слабый пароль не доказывает SQL injection.

## 7. Оценка рисков ИБ, сценарии CR/DL и исправленные YAML

**Команды:**

```bash
cat hardened/docker-compose.yml
cat hardened/vulnerable-app.yml
```

**Объяснение:** Я предложил два исправленных YAML: убрал опасные mounts и привилегии, разделил сети, ограничил ресурсы. Пароль БД передаётся файлом secret; ненужные ключи удалены.



Для этого разбора использую CR как обозначение сценария компрометации хоста через контейнер, DL — как обозначение утечки данных. Это рабочие обозначения сценариев: страница задания не даёт расшифровки сокращений. CR здесь не обозначает уровень severity.

**CR-1.** Предусловие: атакующий получил выполнение команд в vulnerable-web либо вошёл в debug-shell. RW-доступ к корню хоста и расширенные привилегии позволяют попытаться изменить конфигурацию, закрепиться и повлиять на другие процессы. Последствия: нарушение целостности и доступности VM. Доступ к docker.sock создаёт отдельный путь управления Docker. Меры: убрать опасные mounts, privileged, host PID/network и SSH; ограничить права процесса.

**DL-1.** Предусловие: компрометирован процесс с доступом к /hostroot либо получен доступ к Docker API. Атакующий читает доступные конфиги и файлы, извлекает секреты или резервные копии, затем использует полученные учётные данные при наличии сетевой доступности БД. Последствия: утечка данных и дальнейшая компрометация. Меры: минимизация mounts, отсутствие секретов в Git/env, раздельные сети и доступы, ротация ключей. Монтирование файла секрета не защищает от уже скомпрометированного процесса, которому этот секрет разрешён.

Наличие слабого пароля само по себе не доказывает SQL injection. Host networking само по себе не доказывает возможность читать весь трафик. Наличие пакета с CVE не доказывает достижимость уязвимой функции.

### Предварительная оценка

Шкала для этой работы: вероятность L и влияние I от 1 до 5, R=L×I. 1–4 — низкий, 5–9 — средний, 10–16 — высокий, 17–25 — критический. Оценки качественные, для учебного стенда; это не вычисленный CVSS.

| Сценарий | L | I | R | Условие оценки |
| --- | ---: | ---: | ---: | --- |
| CR-1: захват ресурса после компрометации контейнера | 4 | 5 | 20 | Высокая оценка при наличии доступного слабого SSH или первоначального выполнения кода |
| DL-1: чтение файлов и секретов | 4 | 5 | 20 | Компрометированный процесс действительно имеет доступ к файлам |
| Исчерпание CPU/RAM/PID | 3 | 4 | 12 | Нет лимитов и возможно вызвать ресурсоёмкую работу |
| Эксплуатация конкретной CVE | — | — | — | Зависит от достижимости функции; проверка эксплуатацией не выполнялась |

До подтверждения исходных условий L остаётся предположением. После исправления повторите проверки; не объявляйте остаточный риск нулевым.



### hardened/docker-compose.yml

```yaml
# Исправляет параметры запуска. CVE в пакетах требуют отдельного обновления.
services:
  web:
    image: nginx:alpine
    user: nginx
    depends_on: [app]
    ports: ["127.0.0.1:8082:8080"]
    volumes: ["./nginx.conf:/etc/nginx/nginx.conf:ro"]
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    cpus: 0.5
    pids_limit: 100
    networks: [frontend]
    logging: &logging
      driver: json-file
      options: {max-size: "10m", max-file: "3"}
  app:
    image: lab06-app:baseline
    user: "10001:10001"
    working_dir: /app
    command: [gunicorn, --bind, "0.0.0.0:5000", --workers, "2", --access-logfile, "-", "app:app"]
    environment: {DEBUG: "false"}
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 100
    networks: [frontend, backend]
    healthcheck:
      test: [CMD, python, -c, "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)"]
      interval: 10s
      timeout: 3s
      retries: 5
    logging: *logging
  db:
    image: postgres:16-alpine
    user: postgres
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
      POSTGRES_DB: vulnapp
      POSTGRES_USER: vulnuser
    secrets: [db_password]
    volumes:
      - fixed-db:/var/lib/postgresql/data
      - ../db/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    read_only: true
    tmpfs:
      - /tmp:size=64m,mode=1777
      - /var/run/postgresql:size=16m,mode=1777
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 100
    networks: [backend]
    healthcheck:
      test: [CMD, pg_isready, -U, vulnuser, -d, vulnapp]
      interval: 10s
      timeout: 3s
      retries: 5
    logging: *logging
networks:
  frontend:
  backend: {internal: true}
volumes:
  fixed-db:
secrets:
  db_password: {file: ../secrets/db_password.txt}
```

### hardened/vulnerable-app.yml

```yaml
# Исправленный второй стенд: debug-shell удалён.
services:
  web:
    image: nginx:alpine
    user: nginx
    ports: ["127.0.0.1:8083:8080"]
    volumes: ["./standalone-nginx.conf:/etc/nginx/nginx.conf:ro"]
    read_only: true
    tmpfs: ["/tmp:size=64m,mode=1777"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    cpus: 0.5
    pids_limit: 100
    networks: [web]
    logging:
      driver: json-file
      options: {max-size: "10m", max-file: "3"}
networks:
  web:
```

Я сохранил стандартные профили безопасности, убрал опасные mounts и общие namespaces, ограничил CPU/RAM/PID и запись в корневую ФС. БД не публикуется на хост. Пароль БД читается из файла Compose secret; секретный файл не включаю в Git и отчёт. Локальные Compose secrets не означают шифрование файла на хосте. Приложение не использует БД и сессии: PostgreSQL проверяется отдельным SELECT, ненужные DB_URL и APP_SECRET_KEY в исправленном варианте удалены.

**Команды:**

```bash
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml up -d --pull never --wait --wait-timeout 120
sudo docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml up -d --pull never --wait --wait-timeout 120
curl --fail -sS http://127.0.0.1:8082/health
curl --fail -sS http://127.0.0.1:8083/
sudo docker compose -p lab06-fixed -f hardened/docker-compose.yml exec -T db psql -U vulnuser -d vulnapp -c 'SELECT * FROM lab_demo;'
```

**Объяснение и разбор вывода:** Я подтвердил HTTP и SQL после запуска. --pull never сохраняет локальные образы, --wait ожидает запуск и существующие healthcheck, --wait-timeout ограничивает ожидание. Само сообщение Healthy от compose up --wait не доказывает наличие настроенного healthcheck у каждого сервиса. -T отключает TTY при выполнении команды внутри контейнера, curl --fail возвращает ошибку для HTTP-ошибок.

### fixed-status.txt

```text
NAME                IMAGE                COMMAND                  SERVICE   CREATED          STATUS                    PORTS
lab06-fixed-app-1   lab06-app:baseline   "gunicorn --bind 0.0…"   app       18 seconds ago   Up 18 seconds (healthy)   
lab06-fixed-db-1    postgres:16-alpine   "docker-entrypoint.s…"   db        18 seconds ago   Up 18 seconds (healthy)   
lab06-fixed-web-1   nginx:alpine         "/docker-entrypoint.…"   web       18 seconds ago   Up 17 seconds             80/tcp, 127.0.0.1:8082->8080/tcp
```

### fixed-health.txt

```text
{"status":"ok"}
```

### fixed-standalone-status.txt

```text
NAME                     IMAGE          COMMAND                  SERVICE   CREATED         STATUS         PORTS
lab06-vuln-fixed-web-1   nginx:alpine   "/docker-entrypoint.…"   web       7 seconds ago   Up 7 seconds   80/tcp, 127.0.0.1:8083->8080/tcp
```

### fixed-standalone.txt

```text
Hardened lab06 web
```

### fixed-database.txt

```text
 id |       message       
----+---------------------
  1 | Lab06 audit fixture
(1 row)
```

## 8. Анализ уязвимостей из файлов ODT и XLSX

**Команды:**

```bash
python3 scripts/verify_report_formats.py
```

**Объяснение:** Я программно прочитал XLSX/ODT, сверил строки и ID с JSON. Затем разобрал версии, условия эксплуатации и меры; ручной просмотр в LibreOffice не заявляю.

Я программно открыл созданные XLSX и ODT, сопоставил количество строк и наборы ID в XLSX с JSON, проверил наличие ID в ODT. Это проверка содержимого файлов, а не заявление о ручном просмотре в LibreOffice.

| Состояние | Образ | Записей JSON | XLSX | ODT |
| --- | --- | --- | --- | --- |
| до | alpine:latest | 11 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | docker/docker-bench-security:latest | 3 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | lab06-app:baseline | 63 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | nginx:alpine | 16 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | nginx:latest | 465 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | postgres:16-alpine | 84 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| до | python:3.11-alpine | 42 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| после | docker/docker-bench-security:latest | 3 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| после | lab06-app:baseline | 63 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| после | nginx:alpine | 16 | идентификаторы и строки совпадают | открыт; ID присутствуют |
| после | postgres:16-alpine | 84 | идентификаторы и строки совпадают | открыт; ID присутствуют |

Для анализа я использовал ID, пакет, Installed/Fixed Version, Severity, Class/Type, Target и Layer.DiffID. Выборочные записи и разбор приведены далее; конвертация формата сама по себе не подтверждает эксплуатацию.

| Находка | Условия и вывод для стенда | Мера |
| --- | --- | --- |
| Flask / CVE-2023-30861 | Нужны постоянные сессии и кеширующий прокси с соответствующим поведением. В учебном коде и Nginx эти условия не реализованы. | Обновить Flask; исправления данной CVE — 2.2.5/2.3.2 для соответствующих веток. |
| Werkzeug / CVE-2024-34069 | Отладчик, контролируемый атакующим домен, взаимодействие разработчика и PIN. Исправленный стенд запускает Gunicorn с DEBUG=false. | Согласованно обновить Flask/Werkzeug; исправление этой CVE — 3.0.3. |
| urllib3 / CVE-2025-66418 | Истощение CPU/RAM при декодировании ответа недоверенного HTTP-сервера. Исходящих HTTP-запросов в учебном app.py нет. | Обновить совместимый набор requests/urllib3; для данной CVE исправление 2.6.0. |
| jaraco.context / CVE-2026-23949 | Обработка вредоносного tar через уязвимую функцию; достижимость в приложении не установлена. | Обновить базу и компоненты, включая встроенные копии setuptools; исправление 6.1.0. |
| wheel / CVE-2026-24049 | Изменение прав файлов при unpack вредоносного wheel; обычный HTTP-запрос этот путь не доказывает. | Обновить инструменты/базу; исправление 0.46.2, исключить ненужное сборочное ПО из рабочего образа. |
| Go stdlib / CVE-2025-68121 | Находка gobinary в образе PostgreSQL. Нужны TLS session resumption и изменение доверенных CA. Не доказана CVE TLS самого сервера PostgreSQL. | Установить Target бинарника; обновить образ или пересобрать компонент. Для Go 1.24 исправление 1.24.13. |
| libxml2 / CVE-2026-11979 | Проблема xmlcatalog --shell с длинным вводом. Доступность утилиты атакующему в стенде не подтверждена; сопровождающие оспаривают статус security issue. | Проверить применимость; обновить пакет/образ. Trivy указал Alpine 2.13.9-r5. |
| Старый образ Bench | Три CRITICAL-записи — две CVE в libseccomp и musl/musl-utils внутри образа аудитора. | Итоговый CIS выполнен исходниками Bench 1.6.0 на хосте. |

Подробный разбор с первичными источниками сохранён в [docs/cve-analysis.md](https://github.com/SkyFall-77/lab06/blob/develop/docs/cve-analysis.md). Исправление конкретной CVE не означает отсутствия других проблем в этой версии.

## 9. Подготовка отчёта gist

**Команды:**

```bash
python3 scripts/finalize_report.py
python3 scripts/publish_lab.py
```

**Объяснение:** Я подготовил Markdown-отчёт. Генератор читает сохранённые результаты. publish_lab.py создаёт либо обновляет secret gist через GitHub CLI API и оформляет PR; затем записывает фактическую ссылку в этот пункт.

<!-- GIST_STATUS_BEGIN -->
Я опубликовал отчёт в secret gist: https://gist.github.com/SkyFall-77/946d014e93317509fe35c24bd96774f6
<!-- GIST_STATUS_END -->

## 10. Очистка venv, остановка приложения и очистка контейнеров

**Команды:**

```bash
bash scripts/cleanup_lab.sh
deactivate
python3 scripts/complete_cleanup_report.py --docker-prune
```

**Объяснение:** cleanup_lab.sh выполняет down для четырёх проектов без -v. deactivate выходит из venv. complete_cleanup_report.py удаляет только venv этого проекта с pyvenv.cfg. --docker-prune выполняет docker system prune -f из задания: общая очистка остановленных контейнеров, неиспользуемых сетей, dangling-образов и кеша сборки, включая другие проекты. Volumes без специального флага не удаляет.

<!-- CLEANUP_STATUS_BEGIN -->
```text
Дата проверки: 2026-11-30T18:27:53.214022-05:00
venv: каталог отсутствует после шага очистки.
docker system prune -f: выполнен успешно.
Deleted Containers:
9bcc43ff2d284a8f2ebcacafb5e14131487555d6356070f54ad24a184ff692b1
5a0247ae1849aa8fd1599978fa08fe9aacb6a5c278df42b3cf179221bd6038ab
f3b73dfbfca079b5640492de8f680fc7f06a7099be99504c749b2d22ec7a2b19
2df054b41bece25efb99c6018a722b846ec875c2944fb1bddf6dd667dc4def98

Deleted Images:
deleted: sha256:c0806ad2ce3250ab048ea1be6fb86e4a2db097d75eb3afbcc1961363c6dfdc23
deleted: sha256:ad97164d07cbba910f7fb99d465dcd219228bfe9dbe7d3cc9005d0076559bdcb

Deleted build cache objects:
e9i0ndf23eyhr2j1unkw4pxkk
l49r9qdnim78cdtz76lt5j6l6
dahvix97tvb0yj9p740pz7tci
vpm814qo4tnd58s8eoy1onz4h
n303dwgr4tzixwabejfsj4ohp
tvc0gq1maf4ajc1oevtiluocm
tz7v8maap693niygywwavd9jh
l1q0qdpin43wzfuwa56q8uf3f
tggmdpyoznesqzjsmcmt6tzm1
hde3zsznd26atmsvorqp9vgg0
mkx2azl8bsvfkpho5mkirlqz1
kmndlvyo3gz4rk5u229ah73gt
p2rnzkkckpva4msvpyhpb5pj1
4jorsi0ezitcaciudpnb2j8cc
93onhrjdc36833bytzwxjwpy0
tfoiv5ahldjo5ghj0b66au15w
larvhos6lkhguxnvqck7dxt29
r7nzx90ptacr1gc8rpg4oluu3
gor07e2i09b5bowsjmjhc8vdo
06lhs81sflkkroowx4k17qvl8
psx4c7iv40yw60eoheixrxpt5
1asvtqubuvv037k8qgx7g6usv
csg13yzigoga1ezhhdsa0b33l
mgj0jy7fxa9d2pr6epn5fdpwg
5imirimzm85ndqub4u4o6jpeo
o6aux5kphap2y69gr41yohhc8
y30etnaxtlwk0k22njeg1y4f0
upl0luli44mx4rtqb7nzbsdje
mqwn48o18jv1v3hpf5r08b0ue
zeg8pepdijvvegfn80n5aq5fm
m2ckf9fcislzxb18ojcnwkbom
r6w5m56vcjtuynmz6evqzuu2p
ourodagnctas3wx115owlkufq

Total reclaimed space: 220.6MB
```
<!-- CLEANUP_STATUS_END -->

```text
docker compose -p lab06-vuln -f vulnerable-app.yml down
time="2026-11-30T18:24:32-05:00" level=warning msg="Warning: No resource found to remove for project \"lab06-vuln\"."
docker compose -p lab06 -f docker-compose.yml down
docker compose -p lab06-fixed -f hardened/docker-compose.yml down
docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml down
LAB06_CLEANUP_COMPLETED: containers removed; volumes and reports retained.
```

## 11. Сканирование образов из docker-compose.yml через Trivy

**Команды:**

```bash
trivy image --image-src docker --scanners vuln --format json --output audit_reports/json/lab06-app_baseline.json lab06-app:baseline
```

**Объяснение:** Эту форму команды audit.sh применял к образам стендов. --image-src docker выбирает локальный Docker, --scanners vuln включает CVE, --format json задаёт формат, --output — файл. HIGH/CRITICAL ниже отобраны из сохранённого полного JSON, отдельный запуск с --severity не заявляю.

### Исходные образы

| Образ | Пакет/CVE | Уникальных ID в образе | HIGH | CRITICAL |
| --- | --- | --- | --- | --- |
| alpine:latest | 11 | 6 | — | — |
| docker/docker-bench-security:latest | 3 | 2 | — | 3 |
| lab06-app:baseline | 63 | 58 | 26 | — |
| nginx:alpine | 16 | 16 | 6 | — |
| nginx:latest | 465 | 239 | 71 | 1 |
| postgres:16-alpine | 84 | 79 | 32 | 1 |
| python:3.11-alpine | 42 | 37 | 18 | — |

### Образы исправленного стенда и аудитора

| Образ | Пакет/CVE | Уникальных ID в образе | HIGH | CRITICAL |
| --- | --- | --- | --- | --- |
| docker/docker-bench-security:latest | 3 | 2 | — | 3 |
| lab06-app:baseline | 63 | 58 | 26 | — |
| nginx:alpine | 16 | 16 | 6 | — |
| postgres:16-alpine | 84 | 79 | 32 | 1 |

Я различаю записи пакет/CVE и уникальные идентификаторы. Одна CVE может повторяться в разных пакетах и образах. Набор образов до и после различается; разницу сумм не считаю числом исправленных CVE. Настройка Compose не обновляла пакеты. Для устранения находок нужны изменения образов и зависимостей.

## 12. Происхождение уязвимостей по слоям и меры снижения

**Команды:**

```bash
cat app/Dockerfile
cat app/requirements.txt
cat audit_reports/json/lab06-app_baseline.json
cat audit_reports/json/python_3.11-alpine.json
```

**Объяснение:** Я сопоставил Layer.DiffID, пакет и версию между базой и приложением, затем проверил Dockerfile.

**Вывод / результаты:**

| Образ | Компонент | Версия | Layer.DiffID |
| --- | --- | --- | --- |
| lab06-app:baseline | Flask | 2.2.3 | sha256:3d5468ae9af3611549f77e38abfd0efc37ab67dafeebcbc5b5a06d1613dc0b37 |
| lab06-app:baseline | Werkzeug | 2.2.3 | sha256:3d5468ae9af3611549f77e38abfd0efc37ab67dafeebcbc5b5a06d1613dc0b37 |
| lab06-app:baseline | jaraco.context | 5.3.0 | sha256:b9e68eb257198f44d72acb80c8a75c0c7a2b11373d960fcbab891d9625a8b856 |
| lab06-app:baseline | urllib3 | 1.26.20 | sha256:3d5468ae9af3611549f77e38abfd0efc37ab67dafeebcbc5b5a06d1613dc0b37 |
| python:3.11-alpine | jaraco.context | 5.3.0 | sha256:b9e68eb257198f44d72acb80c8a75c0c7a2b11373d960fcbab891d9625a8b856 |

**Разбор вывода:** Совпадающий слой jaraco.context в базе и приложении подтверждает общее происхождение по данным Trivy. Слой Flask/Werkzeug/urllib3 согласуется с RUN pip install -r requirements.txt. Для компонентов сторонних образов без доказательств происхождение не утверждаю. Унаследованные компоненты исправляются обновлением базы, добавленные — обновлением зависимостей. Пиннинг digest повышает воспроизводимость, multi-stage уменьшает состав рабочего образа; они не гарантируют устранения CVE. После обновления нужны проверка совместимости, сборка и Trivy.

## 13. Сравнение CIS Docker Benchmark и Trivy

**Команды:**

```bash
cat audit_reports/cis16/after.log
cat audit_reports/after/summary.json
```

**Объяснение:** Я сопоставил конфигурационный аудит с результатами поиска известных CVE в образах.

| Подход | Предмет проверки | Применение |
| --- | --- | --- |
| Docker Bench / CIS | Конфигурация хоста, daemon, файлов, образов и контейнеров | Аудит хоста и параметров развёртывания |
| Trivy image --scanners vuln | Известные уязвимости пакетов образа | При сборке, перед публикацией и после обновления базы CVE |

Я использую эти проверки совместно. Улучшение контейнерной изоляции уменьшает последствия компрометации, а обновление компонентов устраняет конкретные ошибки в коде зависимостей. Выполненное сравнение подтверждает изменения конфигурации; устранение всех CVE я не заявляю.
