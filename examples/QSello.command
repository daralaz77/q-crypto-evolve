#!/bin/bash
# Doble clic en macOS para abrir Q-Sello fácil (modo práctica, un solo ordenador).
# La primera vez prepara Python solo (examples/preparar.sh); después abre directamente.
cd "$(dirname "$0")/.." || exit 1
if ! bash examples/preparar.sh; then
  [ -t 0 ] && read -r -p "Pulsa Intro para cerrar. "
  exit 1
fi
exec .venv/bin/python examples/qsello_facil.py "$@"
