#!/bin/bash
# Doble clic en macOS: deja en el Escritorio un archivo QSello-fecha.zip para enviárselo a otra persona.
cd "$(dirname "$0")/.." || exit 1
if bash examples/preparar.sh; then .venv/bin/python -B examples/empaquetar.py "$HOME/Desktop"; fi
[ -t 0 ] && read -r -p "Pulsa Intro para cerrar. "
