#!/bin/bash
set -euo pipefail
exec python3 "$(dirname "$0")/emergency-fault-test.py" --modes fail,hang --jobs "${EMERGENCY_FAULT_JOBS:-3}" "$@"
