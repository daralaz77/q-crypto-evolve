#!/bin/bash
# Doble clic en macOS para abrir Q-Sello fácil (modo práctica).
cd "$(dirname "$0")/.." || exit 1
if [ ! -x .venv/bin/python ]; then
  echo "Falta preparar Python una vez. En esta carpeta:"
  echo "  python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.hashes.txt"
  read -r -p "Pulsa Intro para cerrar. "
  exit 1
fi
exec .venv/bin/python examples/qsello_facil.py
