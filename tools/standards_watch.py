"""Vigía de estándares: lista los estándares que afectan a Q-Crypto Evolve y avisa de los que llevan demasiado sin verificarse.

  python tools/standards_watch.py            # tabla (con la fecha de hoy)
  python tools/standards_watch.py --check    # sale con 1 si algo está caducado o por verificar (para el CI o una revisión mensual)
  python tools/standards_watch.py --today 2027-02-01

NO consulta la red ni decide nada por sí solo: el registro (tools/standards.json) lo actualiza quien lee la fuente primaria, con la fecha de esa lectura.
Su valor es que una afirmación de estado nunca se quede vieja sin que alguien lo vea."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

REGISTRO = Path(__file__).resolve().parent / "standards.json"


def evaluar(data: dict, hoy: date) -> list[tuple[str, str, str]]:
    """Devuelve (id, estado_de_vigilancia, detalle) por elemento: AL_DIA | CADUCADO | POR_VERIFICAR."""
    tope = int(data["max_dias_sin_verificar"])
    filas = []
    for it in data["items"]:
        v = it.get("verificado")
        if not v:
            filas.append((it["id"], "POR_VERIFICAR", "nunca verificado"))
            continue
        dias = (hoy - date.fromisoformat(v)).days
        if dias < 0:
            filas.append((it["id"], "POR_VERIFICAR", f"fecha de verificación en el futuro ({v})"))
        elif dias > tope:
            filas.append((it["id"], "CADUCADO", f"verificado hace {dias} días (tope {tope})"))
        else:
            filas.append((it["id"], "AL_DIA", f"verificado hace {dias} días"))
    return filas


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--today", default=None, help="AAAA-MM-DD (para pruebas); por defecto, hoy")
    ap.add_argument("--file", default=str(REGISTRO))
    a = ap.parse_args(argv)
    data = json.loads(Path(a.file).read_text(encoding="utf-8"))
    hoy = date.fromisoformat(a.today) if a.today else date.today()
    filas = evaluar(data, hoy)
    por_id = {it["id"]: it for it in data["items"]}
    for id_, est, det in filas:
        it = por_id[id_]
        print(f"[{est:13}] {id_:18} {it['tema']}\n               estado: {it['estado']}\n               {det} · fuente: {it['fuente']}\n               efecto en qce: {it['efecto_en_qce']}")
    malos = [f for f in filas if f[1] != "AL_DIA"]
    print(f"\n{len(filas) - len(malos)} al día, {len(malos)} por revisar.")
    return 1 if (a.check and malos) else 0


if __name__ == "__main__":
    sys.exit(main())
