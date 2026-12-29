#!/bin/bash
# Browser checks for the client web UI and the relay admin console.
#   npm ci --prefix tests/browser && tests/browser/run.sh
# Needs Google Chrome, and sinduk installed with the web and server extras ($PYTHON, default: python).
set -u
here=$(cd "$(dirname "$0")" && pwd)
export PYTHON=${PYTHON:-python} PYTHONPATH=$(dirname "$(dirname "$here")")
status=0
for script in behaviour appearance admin_session inbox join_page invite_flow machines; do
  home=$(mktemp -d)
  touch "$home/.sinduk-browser-test"
  HOME=$home "$PYTHON" "$here/serve.py" > "$home/serve.log" 2>&1 &
  server=$!
  for _ in $(seq 60); do
    curl -s -o /dev/null http://127.0.0.1:58471/ && curl -s -o /dev/null http://127.0.0.1:58480/health && break
    sleep 0.25
  done
  echo "== $script"
  HOME_T=$home SHOT=${SCREENSHOTS:-$home/screenshots} node "$here/$script.js" || { status=1; tail -20 "$home/serve.log"; }
  kill "$server"
  wait "$server" 2>/dev/null
  rm -rf "$home"
done
exit $status
