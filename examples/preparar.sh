#!/bin/bash
# Deja Python listo para las apps de Q-Sello. La primera vez instala; las demás no hace nada.
# Lo llaman los archivos .command (doble clic). Instala solo lo de requirements.hashes.txt, comprobado por hash, dentro de la carpeta .venv.
cd "$(dirname "$0")/.." || exit 1
MARCA=.venv/creado-por-qsello

lista() {  # ¿ya funciona?
  [ -x .venv/bin/python ] && .venv/bin/python -B -c 'import sys; sys.path.insert(0, "."); from qce.sealed import envelope; envelope.SUITES["standard"].generate()' >/dev/null 2>&1
}

# Si la carpeta .venv la preparó otra persona (desarrollo) y funciona, no se toca. Si la creó Q-Sello, se actualiza cuando cambian los requisitos.
if lista && { [ ! -f "$MARCA" ] || cmp -s "$MARCA" requirements.hashes.txt; }; then exit 0; fi

if [ -e .venv ] && [ ! -f "$MARCA" ]; then
  echo "Hay una carpeta .venv que no creó Q-Sello y no sirve. Cámbiale el nombre y vuelve a abrir."
  exit 1
fi

buscar_python() {
  local candidatos c ruta
  candidatos=${QSELLO_PYTHONS:-"python3.14 python3.13
    /opt/homebrew/bin/python3.14 /opt/homebrew/bin/python3.13 /usr/local/bin/python3.14 /usr/local/bin/python3.13
    /Library/Frameworks/Python.framework/Versions/3.14/bin/python3 /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 python3"}
  for c in $candidatos; do
    ruta=$(command -v "$c" 2>/dev/null) || continue
    # En macOS /usr/bin/python3 es antiguo y, sin las herramientas de Apple, abre un aviso de instalación.
    [ "$ruta" = /usr/bin/python3 ] && [ "$(uname)" = Darwin ] && continue
    "$ruta" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 13))' >/dev/null 2>&1 && { echo "$ruta"; return 0; }
  done
  return 1
}

if ! PY=$(buscar_python); then
  echo "Falta Python 3.13 o más nuevo. Se instala una sola vez, como cualquier programa:"
  echo "  1. Entra en https://www.python.org/downloads/ y descarga el instalador."
  echo "  2. Instálalo (siguiente, siguiente, instalar)."
  echo "  3. Vuelve a hacer doble clic en Q-Sello."
  if [ -t 0 ] && [ "$(uname)" = Darwin ]; then
    read -r -p "¿Abro esa página ahora? (s/n) " r
    [ "$r" = s ] && open "https://www.python.org/downloads/"
  fi
  exit 1
fi

echo "Preparando Q-Sello (solo la primera vez, con internet; tarda un minuto o dos)…"
"$PY" -m venv --clear .venv && : > "$MARCA" || { echo "No se pudo crear la carpeta .venv aquí."; exit 1; }
if ! .venv/bin/python -m pip install --quiet --disable-pip-version-check --require-hashes --only-binary=:all: -r requirements.hashes.txt; then
  echo "No se pudo descargar lo necesario. Revisa la conexión a internet y vuelve a hacer doble clic."
  exit 1
fi
cp requirements.hashes.txt "$MARCA"
lista || { echo "La preparación terminó pero Q-Sello no arranca en este equipo."; exit 1; }
echo "Listo."
