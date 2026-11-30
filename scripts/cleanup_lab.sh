#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
mkdir -p audit_reports/text
logfile="$PWD/audit_reports/text/cleanup.txt"
{
  for project in lab06-vuln lab06 lab06-fixed lab06-vuln-fixed; do
    case "$project" in
      lab06) file=docker-compose.yml ;;
      lab06-vuln) file=vulnerable-app.yml ;;
      lab06-fixed) file=hardened/docker-compose.yml ;;
      lab06-vuln-fixed) file=hardened/vulnerable-app.yml ;;
    esac
    echo "docker compose -p $project -f $file down"
    sudo docker compose -p "$project" -f "$file" down
    remaining="$(sudo docker ps -aq --filter "label=com.docker.compose.project=$project")"
    if [[ -n "$remaining" ]]; then
      echo "ERROR: containers remain for $project" >&2
      exit 1
    fi
  done
  echo 'LAB06_CLEANUP_COMPLETED: containers removed; volumes and reports retained.'
} 2>&1 | tee "$logfile"
