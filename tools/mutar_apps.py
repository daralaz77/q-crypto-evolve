#!/usr/bin/env python3
"""¿Las pruebas de las apps de Q-Sello notan un control quitado?

Sustituye, uno a uno, CADA `raise` de las dos apps por `pass` y ejecuta sus pruebas en una copia temporal. Un mutante que las deja en verde
es un rechazo que nadie vigila. Es mecánico a propósito: no elige qué mirar. No cubre otros fallos (una condición mal escrita, un orden
equivocado) y no forma parte de las puertas G1–G6.

Uso:  .venv/bin/python tools/mutar_apps.py [--trabajos 4]
"""
from __future__ import annotations

import argparse
import ast
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = {"examples/qsello_distancia.py": "tools/tests/test_qsello_distancia.py", "examples/qsello_facil.py": "tools/tests/test_qsello_facil.py"}
# Las claves de las pruebas se derivan con menos coste para que la tanda termine; las pruebas que fijan el coste real siguen comprobando la constante.
FAST = "from qce.sealed import keys\nkeys.save_secret.__defaults__ = ('', None, 2**14)\n"
TIMEOUT_S = 900


def _exits(node: ast.Raise) -> bool:
    """`raise SystemExit(main())` termina el programa: no es un rechazo."""
    return isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name) and node.exc.func.id == "SystemExit"


def mutants(source: str) -> list[tuple[int, str, str]]:
    """(línea, texto quitado, fuente mutada) por cada `raise`. Las columnas de `ast` son de bytes, así que se corta sobre bytes."""
    lines = source.encode().splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    raw, found = b"".join(lines), []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Raise) and node.end_lineno is not None and node.end_col_offset is not None and not _exits(node):
            a, b = starts[node.lineno - 1] + node.col_offset, starts[node.end_lineno - 1] + node.end_col_offset
            found.append((node.lineno, " ".join(raw[a:b].decode().split()), (raw[:a] + b"pass" + raw[b:]).decode()))
    return sorted(found)


def run(app: str, mutated: str | None, first: str | None = None, only: str | None = None) -> tuple[bool, str | None]:
    """(¿las pruebas de `app` pasan con `mutated` en su lugar?, prueba que falló). `first` se ejecuta antes y sola: solo ACELERA, porque si pasa decide la batería entera."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        for folder in ("qce", "examples"):
            shutil.copytree(ROOT / folder, work / folder, ignore=shutil.ignore_patterns("__pycache__"))
        (work / "tools" / "tests").mkdir(parents=True)
        shutil.copy2(ROOT / APPS[app], work / APPS[app])
        (work / "conftest.py").write_text(FAST, encoding="utf-8")
        if mutated is not None:
            (work / app).write_text(mutated, encoding="utf-8")
        def tests(target: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([sys.executable, "-B", "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", target], cwd=work,
                                  capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT_S,
                                  env={"PYTHONPATH": str(work), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"})

        try:
            if first and mutated is not None and first.startswith(APPS[app] + "::") and tests(first).returncode == 1:
                return False, first
            done = tests(only or APPS[app])
        except subprocess.TimeoutExpired:
            return False, None  # un mutante que cuelga las pruebas también se nota
        if only:
            return done.returncode == 0, None
        if done.returncode not in (0, 1) or (mutated is None and done.returncode):
            raise RuntimeError(f"{app}: las pruebas no se pudieron ejecutar\n{done.stdout[-2000:]}{done.stderr[-2000:]}")
        failed = re.search(r"^FAILED (\S+)", done.stdout, re.M)
        return done.returncode == 0, failed.group(1) if failed else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mutación de los rechazos de las apps de Q-Sello")
    ap.add_argument("--trabajos", type=int, default=4)
    args = ap.parse_args(argv)
    alive = 0
    for app in APPS:
        run(app, None)  # la línea base tiene que estar en verde
        todo = mutants((ROOT / app).read_text(encoding="utf-8"))
        with ThreadPoolExecutor(max_workers=max(1, args.trabajos)) as pool:
            survived = [m for m, (passed, _) in zip(todo, pool.map(lambda m, a=app: run(a, m[2]), todo), strict=True) if passed]
        print(f"{app}: {len(todo) - len(survived)} de {len(todo)} rechazos vigilados", flush=True)
        for line, text, _ in survived:
            print(f"   sin vigilancia, línea {line}: {text[:120]}", flush=True)
        alive += len(survived)
    return 1 if alive else 0


if __name__ == "__main__":
    raise SystemExit(main())
