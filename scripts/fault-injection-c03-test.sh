#!/bin/bash
set -euo pipefail
exec python3 "$(dirname "$0")/fault-injection-test.py" --mode c03 "$@"
