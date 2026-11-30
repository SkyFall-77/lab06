#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
phase="${1:-before}"
case "$phase" in
  before) reports="$PWD/audit_reports" ;;
  after) reports="$PWD/audit_reports/after" ;;
  *) echo 'Usage: ./audit.sh [before|after]' >&2; exit 2 ;;
esac
for tool in docker trivy python3; do command -v "$tool" >/dev/null; done
docker info >/dev/null
python3 -c 'import openpyxl; import odf'
mkdir -p "$reports"/{json,text,xlsx,odt}
exec > >(tee "$reports/text/audit-run.log") 2>&1
bench="${DOCKER_BENCH_IMAGE:-docker/docker-bench-security:latest}"
docker image inspect "$bench" >/dev/null 2>&1 || docker pull "$bench"
{
  date -u --iso-8601=seconds
  uname -srmo
  docker version
  docker compose version
  trivy --version
} > "$reports/text/versions.txt"

if [[ "$phase" == before ]]; then
  mapfile -t images < <({
    docker compose -p lab06 -f docker-compose.yml config --images
    docker compose -p lab06-vuln -f vulnerable-app.yml config --images
    printf '%s\n' python:3.11-alpine "$bench"
  } | sort -u)
else
  mapfile -t images < <({
    docker compose -p lab06-fixed -f hardened/docker-compose.yml config --images
    docker compose -p lab06-vuln-fixed -f hardened/vulnerable-app.yml config --images
    printf '%s\n' "$bench"
  } | sort -u)
fi
failed=0
printf '%s\n' "${images[@]}" > "$reports/text/scanned-images.txt"
for img in "${images[@]}"; do
  safe="$(printf '%s' "$img" | sed 's/[^a-zA-Z0-9._-]/_/g')"
  echo "Scanning $img"
  docker image inspect "$img" --format 'Id={{.Id}} Digests={{json .RepoDigests}} Layers={{json .RootFS.Layers}}' \
    > "$reports/text/$safe-image.txt" 2>&1 || true
  docker history --no-trunc "$img" > "$reports/text/$safe-history.txt" 2>&1 || true
  # Всегда свежий JSON: файл от неудавшейся предыдущей попытки не засчитывается.
  rm -f -- "$reports/json/$safe.json"
  if ! trivy image --image-src docker --scanners vuln --timeout 15m --exit-code 0 \
    --format json --output "$reports/json/$safe.json" "$img"; then
    failed=1
    echo "ERROR: Trivy failed for $img"
  fi
done

mounts=(-v /var/run/docker.sock:/var/run/docker.sock:ro -v /etc:/etc:ro -v /var/lib:/var/lib:ro)
for file in /usr/bin/containerd /usr/bin/runc; do
  [[ ! -f "$file" ]] || mounts+=(-v "$file:$file:ro")
done
for directory in /usr/lib/systemd /var/log; do
  [[ ! -d "$directory" ]] || mounts+=(-v "$directory:$directory:ro")
done
# Не перекрываем /usr/bin контейнера: там его dumb-init и Docker CLI.
if ! docker run --rm --network host --pid host --userns host \
  --cap-add audit_control --security-opt no-new-privileges \
  --label docker_bench_security "${mounts[@]}" "$bench" -b \
  2>&1 | tee "$reports/text/docker-bench-security-cis.txt"; then
  failed=1
  echo 'ERROR: Docker Bench failed; its output is not a successful CIS audit.'
fi
if ! python3 scripts/convert_reports.py "$reports"; then failed=1; fi
if (( failed )); then
  echo 'Audit incomplete: inspect errors before writing conclusions.'
  exit 1
fi
echo "Audit commands completed. Reports: $reports"
