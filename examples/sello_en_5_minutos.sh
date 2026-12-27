#!/usr/bin/env bash
# Q-Sello en 5 minutos: un documento que NINGUNA persona abre sola.
# Ana lo sella; para abrirlo hacen falta 2 de 3 custodios (Bea, Carla, Dani) y la solicitud firmada de Gil.
# Es una demostración de LABORATORIO: todo ocurre en una carpeta temporal y se borra al final.
# Frases de ejemplo ficticias (solo para esta demo; en la vida real cada persona usa la suya, por terminal).
#
# Uso:  examples/sello_en_5_minutos.sh          (desde la raíz del repositorio, con .venv creado)
set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PY:-$RAIZ/.venv/bin/python}"
export PYTHONPATH="$RAIZ${PYTHONPATH:+:$PYTHONPATH}"
Q="$PY -m qce.sealed"
T="$(mktemp -d "${TMPDIR:-/tmp}/sello.XXXXXX")"
trap 'rm -rf "$T"' EXIT
cd "$T"

umask 077
printf 'frase-de-demo-ana-0001' > f.ana
printf 'frase-de-demo-gil-0002' > f.gil
printf 'frase-de-demo-bea-0003' > f.bea
printf 'frase-de-demo-carla-04' > f.carla
printf 'frase-de-demo-dani-005' > f.dani
printf 'frase-de-demo-abre-006' > f.abre

paso() { printf '\n== %s\n' "$*"; }

paso "1. Se crean las identidades (emisor Ana, solicitante Gil, tres custodios y una clave de apertura)"
$Q keygen emisor ana   --passphrase-file f.ana   >/dev/null
$Q keygen emisor gil   --passphrase-file f.gil   >/dev/null
$Q keygen custodio bea   --passphrase-file f.bea   >/dev/null
$Q keygen custodio carla --passphrase-file f.carla >/dev/null
$Q keygen custodio dani  --passphrase-file f.dani  >/dev/null
$Q keygen custodio apertura --passphrase-file f.abre >/dev/null
ls *.pub

paso "2. Ana sella un documento (2 de 3 custodios, solicitante autorizado: Gil)"
printf 'Documento reservado: instrucciones de recuperación de la clave maestra.\n' > secreto.txt
$Q seal secreto.txt secreto.qsel --passphrase-file f.ana --sender ana.key --opener gil.pub \
   --group custodios:2:bea.pub,carla.pub,dani.pub >/dev/null
$Q info secreto.qsel --sender-pub ana.pub | head -12

paso "3. Gil pide la apertura (firmada) con una razón escrita"
$Q stub secreto.qsel --sender-pub ana.pub --out secreto.resguardo >/dev/null
$Q request secreto.resguardo --sender-pub ana.pub --key gil.key --passphrase-file f.gil \
   --to apertura.pub --reason "recuperación acordada en comité" --out solicitud.req >/dev/null
# Cada custodio mira la solicitud antes de entregar. Aquí el guion la muestra y responde con --yes; una persona escribiría «si» en su terminal.
$Q show-request secreto.resguardo --sender-pub ana.pub --request solicitud.req

paso "4. UN solo custodio NO basta: con la participación de Bea sola, la apertura falla"
$Q contribute secreto.resguardo --sender-pub ana.pub --key bea.key --passphrase-file f.bea --request solicitud.req --out bea.part --yes >/dev/null
if $Q open secreto.qsel intento.txt --sender-pub ana.pub --key apertura.key --passphrase-file f.abre bea.part >/dev/null 2>&1; then
  echo "ERROR: se abrió con un solo custodio"; exit 1
else
  echo "(esperado) rechazado: falta el quórum"; test ! -e intento.txt
fi

paso "5. Con un SEGUNDO custodio (Carla) se alcanza el quórum y se abre"
$Q contribute secreto.resguardo --sender-pub ana.pub --key carla.key --passphrase-file f.carla --request solicitud.req --out carla.part --yes >/dev/null
$Q open secreto.qsel abierto.txt --sender-pub ana.pub --key apertura.key --passphrase-file f.abre bea.part carla.part >/dev/null
cmp secreto.txt abierto.txt && echo "OK: el documento abierto es idéntico al original"

printf '\nListo. Límites: laboratorio sin revisión externa; ver docs/SEALED_ENVELOPE.md y LIMITATIONS.md.\n'
