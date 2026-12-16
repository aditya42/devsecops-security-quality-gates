#!/usr/bin/env bash
# Two constant loopback URLs. The plan contains no discovery or active jobs.
set -euo pipefail
cd "$(dirname "$0")/.."
output="${1:?provide the private working directory}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
test -f sample/target/sample.jar
test -x "${ZAP_SH:?set ZAP_SH to the absolute path of zap.sh}"
java -cp 'sample/target/sample.jar:sample/target/dependency/*' lab.Sample > "$output/sample.log" 2>&1 &
app=$!
trap 'kill "$app" 2>/dev/null || true; wait "$app" 2>/dev/null || true' EXIT
for _ in {1..50}; do
  kill -0 "$app"
  if curl -fsS --noproxy '*' --max-time 2 http://127.0.0.1:18086/health 2>/dev/null | grep -qx OK; then break; fi
  sleep 0.2
done
kill -0 "$app"
curl -fsS --noproxy '*' --max-time 3 http://127.0.0.1:18086/health | grep -qx OK
cp config/passive.yaml "$output/plan.yaml"
(
  cd "$output"
  "$ZAP_SH" -cmd -dir "$output/zap-home" -config autoupdate.checkOnStart=false -autorun "$output/plan.yaml"
)
kill -0 "$app"
test -s "$output/zap.json"
