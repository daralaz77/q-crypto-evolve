#!/usr/bin/env python3
"""Crea un archivo pequeño (QSello.zip) para enviar Q-Sello a otra persona: lo descomprime y hace doble clic.

Lleva solo lo necesario para ejecutar las apps. No lleva claves, cajas, .venv ni el historial del proyecto.
El mismo código produce el mismo archivo byte a byte, así que su huella SHA-256 sirve para comparar dos copias.

Uso:  .venv/bin/python examples/empaquetar.py [carpeta de destino]
"""
from __future__ import annotations

import hashlib
import io
import sys
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOP = "QSello"
FILES = ("examples/qsello_facil.py", "examples/qsello_distancia.py", "examples/preparar.sh", "examples/QSello.command",
         "examples/QSelloDistancia.command", "requirements.hashes.txt", "LICENSE", "LIMITATIONS.md")
LAUNCHERS = {"Abrir Q-Sello.command": "examples/QSelloDistancia.command", "Abrir Q-Sello en un solo ordenador.command": "examples/QSello.command"}
LEEME = """Q-SELLO — un documento que nadie puede abrir solo (hacen falta 2 de 3 personas)

PARA EMPEZAR (macOS)
1. Descomprime este archivo (doble clic) y deja la carpeta QSello donde quieras guardarla.
2. Doble clic en «Abrir Q-Sello».
3. La primera vez macOS NO lo abrirá y mostrará un aviso, porque no está firmado por un desarrollador registrado.
   a) En el aviso pulsa «Cerrar». NO pulses «Mover al basurero».
   b) Justo después, abre Ajustes del Sistema → Privacidad y seguridad y baja hasta «Seguridad».
   c) Pulsa el botón que hay junto al nombre del archivo («Abrir igualmente» o «Abrir de todos modos»).
   d) macOS pregunta otra vez: elige abrir y escribe la contraseña de tu Mac o usa Touch ID. Solo hace falta una vez.
   (En macOS 14 o anterior basta clic derecho → Abrir.)
4. Si falta Python, la ventana te dice cómo instalarlo desde python.org (una sola vez).
5. La primera vez tarda un minuto o dos y necesita internet. Las siguientes abre directamente.

«Abrir Q-Sello» es para que cada persona use SU ordenador. La otra opción es para probar con las tres en uno solo.

ANTES DE FIARTE
- Acepta este archivo solo de alguien en quien confíes y que te lo dé directamente: quien lo cambie podría quedarse con tu contraseña.
- Es un laboratorio sin revisión externa: no guardes secretos reales. Lee LIMITATIONS.md.
- Tus claves quedan en la carpeta «QSello-distancia» de tu usuario, no dentro de esta. Borrar esta carpeta no las borra.
- Después de crear tu tarjeta, pulsa «Copia de mis llaves» y guarda ese archivo en una memoria USB. Sin copia, si se rompe el ordenador pierdes tu parte.
- La app te pedirá códigos: pídelos por teléfono o en persona, nunca por el mismo chat por el que llegó el archivo.
- Si no podréis hablar, acordad antes una frase por pareja (al menos 4 palabras, algo que solo sepáis las dos) y no la escribáis en ningún chat.

En Linux: bash examples/QSelloDistancia.command  — En Windows no se ha probado.
"""


def contents() -> list[tuple[str, bytes, bool]]:
    """(ruta dentro del zip, bytes, ¿ejecutable?) en orden fijo."""
    sources = sorted(p for p in (ROOT / "qce").rglob("*.py") if "__pycache__" not in p.parts)
    out = [(p.relative_to(ROOT).as_posix(), p.read_bytes(), False) for p in sources]
    out += [(name, (ROOT / name).read_bytes(), name.endswith((".command", ".sh"))) for name in FILES]
    for name, target in LAUNCHERS.items():
        script = f'#!/bin/bash\ncd "$(dirname "$0")" || exit 1\nexec bash {target} "$@"\n'
        out.append((name, script.encode(), True))
    out.append(("LEEME.txt", LEEME.encode(), False))
    return sorted(out)


def build() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, executable in contents():
            info = zipfile.ZipInfo(f"{TOP}/{name}", (2026, 1, 1, 0, 0, 0))  # fecha fija: mismo código, mismo archivo
            info.create_system, info.compress_type = 3, zipfile.ZIP_DEFLATED  # 3 = Unix: conserva el permiso de ejecución
            info.external_attr = (0o100755 if executable else 0o100644) << 16
            z.writestr(info, data)
    return out.getvalue()


def write(folder: Path) -> Path:
    """Nunca sobrescribe: si ya hay uno de hoy, añade un número."""
    data, stem = build(), f"QSello-{date.today().isoformat()}"
    for n in range(1, 100):
        target = folder / (f"{stem}.zip" if n == 1 else f"{stem}-{n}.zip")
        try:
            with open(target, "xb") as fh:
                fh.write(data)
        except FileExistsError:
            continue
        return target
    raise SystemExit("Hay demasiados paquetes de hoy en esa carpeta.")


def main(argv: list[str]) -> int:
    target = write(Path(argv[0]) if argv else Path.cwd())
    print(f"Creado: {target}\nTamaño: {target.stat().st_size // 1024} KB\nHuella SHA-256: {hashlib.sha256(target.read_bytes()).hexdigest()}")
    print("Envíalo directamente a la persona. Dentro, LEEME.txt explica qué hacer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
