#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PIP_WHEEL="$(ls wheels/pip-*.whl | head -n1)"
python3 -m venv --without-pip .venv
.venv/bin/python "$PIP_WHEEL/pip" install --quiet --no-index "$PIP_WHEEL"
.venv/bin/python -m pip install --quiet --no-index --find-links wheels/ \
  --require-hashes -r requirements.txt
.venv/bin/python -m pip check && echo OK
