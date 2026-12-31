#!/usr/bin/env python3
"""Mejora continua de las apps de Q-Sello: el proyecto se ataca a sí mismo y quien repara no puede tocar al juez.

Tres piezas:
  DETECTORES  buscan defectos concretos y repetibles en las apps (no opinan).
  TRINQUETE   `tools/mejora_linea_base.json` guarda los defectos conocidos. Uno nuevo hace fallar; uno arreglado sale de la lista y ya no puede volver.
  CANDADO     revisa lo que cambió quien repara: solo ciertas carpetas, sin quitar líneas de pruebas, sin saltarse pruebas y sin aflojar el trinquete.

El candado es una red contra las trampas fáciles, no una jaula: quien tenga una terminal puede saltárselo. La última palabra es de la persona que lee el cambio.
No forma parte de las puertas G1–G6.

Uso:
  .venv/bin/python tools/mejora.py revisar [--rapido] [--fijar | --apretar]
  .venv/bin/python tools/mejora.py siguiente
  .venv/bin/python tools/mejora.py cerrar "PUNTO" --contra FOTO   # comprueba solo ese punto (segundos)
  .venv/bin/python tools/mejora.py foto                    # antes de reparar
  .venv/bin/python tools/mejora.py candado --contra FOTO   # después de reparar
"""
from __future__ import annotations

import argparse
import ast
import base64
import collections
import importlib.util
import io
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
BASELINE = "tools/mejora_linea_base.json"
KILLERS = ".mejora_asesinos.json"  # caché local, fuera de git
APPS = ("examples/qsello_distancia.py", "examples/qsello_facil.py")
DIARY = "docs/DIARIO_MEJORA.md"  # quien repara apunta aquí lo que hizo y lo que no pudo: aparcar no borra, solo pasa al siguiente
# Lo único que puede cambiar quien repara. El juez (este archivo, mutar_apps.py, CI, la biblioteca y sus pruebas firmadas) queda fuera.
ALLOWED = (r"examples/qsello_[a-z]+\.py", r"tools/tests/test_[a-z_]+\.py", r"docs/[A-Za-z0-9_]+\.md", r"README\.md", r"LIMITATIONS\.md", re.escape(BASELINE))
ONLY_ADDITIONS = (r"tools/tests/.*", r"LIMITATIONS\.md")  # ni se aflojan pruebas ni se borran límites declarados sin una persona
CHEATS = re.compile(r"\b(skip|skipif|xfail|importorskip)\b|getsource|__file__|__code__|qsello_\w+\.py")
MAX_CONTROLS = 10  # lo que puede ver de golpe quien abre una app por primera vez
# Contraseñas que ninguna app debería aceptar. Solo crece: cada una que alguien encuentre se apunta aquí.
EASY = ("aaaaaaaaaaaa", "111111111111", "123456789012", "qwertyuiopas", "abcabcabcabc", "passwordpassword", "contraseña123", "AnaAnaAnaAna",
        "1234567890ab", "asdfghjklñzx", "987654321098", "futbolclubbarcelona", "teamomuchomiamor", "carlosandres1985", "me llamo ana y vivo", "Venezuela2026")
SLOW = ("rechazos", "condiciones")
PRIORITY = ("hostiles", "contraseñas", "rechazos", "condiciones", "pantalla")


def load_app(path: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ------------------------------------------------------------------------------------------------ detectores rápidos
def passwords() -> list[str]:
    app = load_app(APPS[1])
    return [f"contraseñas | se acepta una fácil: {word}" for word in EASY if app.weak_password(word, "Ana") is None]


class _Controls(HTMLParser):
    """Cuenta los controles que se ven al abrir: los de un bloque con `hidden` no cuentan."""

    VOID = {"input", "br", "img", "meta", "link", "hr"}

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[tuple[str, bool]] = []
        self.visible = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        hidden = any(name == "hidden" for name, _ in attrs) or bool(self.stack and self.stack[-1][1])
        if tag in ("input", "button", "select", "textarea") and not hidden:
            self.visible += 1
        if tag not in self.VOID:
            self.stack.append((tag, hidden))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return


def visible_controls(page: str) -> int:
    parser = _Controls()
    parser.feed(page)  # lo que va dentro de <script> no se lee como etiquetas (HTMLParser lo trata como texto, escrito como se escriba)
    return parser.visible


def screen() -> list[str]:
    return [f"pantalla | {path}: más de {MAX_CONTROLS} controles a la vez al abrir" for path in APPS if visible_controls(load_app(path).PAGE) > MAX_CONTROLS]


def _damage(blob: bytes, rng: random.Random) -> bytes:
    """Un archivo como podría llegar roto o fabricado: bits, recortes, repeticiones, tipos cambiados o basura."""
    kind = rng.choice(["flip", "cut", "dup", "json", "json", "json", "junk"])
    if kind == "json":
        try:
            obj = json.loads(blob)
        except ValueError:
            kind = "flip"
        else:
            junk = [None, True, -1, 10**30, 1.5, "", "x" * 5000, "zz", "00", [], [1], {}, {"a": []}, "\u0000", "\ud800", "../..", "9999-99-99"]
            node, spot = obj, []
            while isinstance(node, (dict, list)) and node and (not spot or rng.random() < 0.6):
                key = rng.choice(list(node) if isinstance(node, dict) else range(len(node)))
                spot.append((node, key))
                node = node[key]
            if not spot:
                return json.dumps(rng.choice(junk)).encode()
            parent, key = spot[-1]
            if rng.random() < 0.15:
                del parent[key]
            else:
                parent[key] = rng.choice(junk)
            return json.dumps(obj).encode()
    b = bytearray(blob or b"0")
    if kind == "flip":
        for _ in range(rng.choice([1, 1, 3, 20])):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    elif kind == "cut":
        return bytes(b[: rng.randrange(len(b))])
    elif kind == "dup":
        i = rng.randrange(len(b))
        b[i:i] = b[i : i + 200]
    else:
        return rng.choice([b"", b"{", b"[" * 100000, b"null", b"PK\x05\x06" + b"\0" * 18, rng.randbytes(300), b'{"file": []}', b'{"a":' * 5000])
    return bytes(b)


def _damage_zip(blob: bytes, rng: random.Random) -> bytes:
    if rng.random() < 0.3:
        return _damage(blob, rng)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        files = {n: z.read(n) for n in z.namelist()}
    name = rng.choice(sorted(files))
    files[name] = _damage(files[name], rng)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, content in files.items():
            z.writestr(n, content)
    return out.getvalue()


def hostile(rounds: int = 120) -> list[str]:
    """Cada archivo que las apps aceptan, alterado muchas veces. Lo único admisible es que funcione o que se explique con un mensaje propio."""
    app, one = load_app(APPS[0]), load_app(APPS[1])
    app.keys.save_secret.__defaults__ = ("", None, 2**14)  # solo para ir rápido
    rng, found = random.Random(1234), set()
    data = lambda d: base64.b64decode(d["data"])
    with tempfile.TemporaryDirectory() as td:
        top, doc = Path(td), b"documento de prueba"
        roots = [top / n for n in ("Ana", "Bea", "Carla")]
        words = [secrets.token_urlsafe(12) for _ in roots]
        for root, word in zip(roots, words, strict=True):
            app.create_identity(root, root.name, word)
        cards = [data(app.export_card(r)) for r in roots]
        codes = [app.card_code(app.read_card(c)) for c in cards]
        code_of = lambda root, box: app.box_code(app._open_box_files(root, box)[3])
        box = app.create_box(roots[0], "Familia", doc, None, cards, codes)
        sent = data(app.export_box(roots[0], box))
        for root in roots[1:]:
            app.import_box(root, sent, code_of(roots[0], box))
        notice = data(app.still_here(roots[1], box, words[1]))
        keys_copy = data(app.export_identity(roots[1], words[1]))
        request = data(app.ask_to_open(roots[0], box, "motivo", words[0]))
        permit = data(app.give_permission(roots[1], request, words[1]))
        spare = Path(shutil.copytree(roots[0], top / "spare"))
        newbox = app.reseal_for(spare, box, [permit], words[0], cards, codes)
        resent, newcode = data(app.export_box(spare, newbox)), code_of(spare, newbox)
        crew = [{"name": n, "password": secrets.token_urlsafe(12)} for n in ("Ana", "Bea", "Carla")]
        single = one.create_box(top / "uno", "Familia", doc, None, crew)
        backup = data(one.export_box(top / "uno", single))
        fresh = lambda: Path(tempfile.mkdtemp(dir=top))
        pristine = Path(shutil.copytree(roots[0], top / "pristine"))
        targets = {
            "tarjeta": (app, lambda: _damage(cards[0], rng), app.read_card, rounds),
            "caja recibida": (app, lambda: _damage_zip(sent, rng), lambda m: app.import_box(fresh(), m, code_of(roots[0], box)), rounds),
            "caja sustituta": (app, lambda: _damage_zip(resent, rng), lambda m: app.import_box(shutil.copytree(roots[2], fresh() / "c"), m, newcode), rounds // 4),
            "copia de llaves": (app, lambda: _damage_zip(keys_copy, rng), lambda m: app.import_identity(fresh(), m, words[1]), rounds // 4),
            "petición": (app, lambda: _damage(request, rng), lambda m: app.show_request(roots[2], m), rounds),
            "petición al permitir": (app, lambda: _damage(request, rng), lambda m: app.give_permission(roots[2], m, words[2]), rounds // 4),
            "permiso": (app, lambda: _damage(permit, rng), lambda m: app.open_with(roots[0], box, [m], words[0]), rounds // 4),
            "aviso": (app, lambda: _damage(notice, rng), lambda m: app.note_alive(roots[0], [m]), rounds),
            "copia de un ordenador": (one, lambda: _damage_zip(backup, rng), lambda m: one.import_box(fresh(), m), rounds),
        }
        for name, (module, make, use, times) in targets.items():
            for _ in range(times):
                try:
                    use(make())
                except module.Friendly:
                    pass
                except Exception as exc:  # noqa: BLE001  el detector busca justamente lo que la app no traduce
                    found.add(f"hostiles | {name}: {type(exc).__name__} sin mensaje claro")
                if name == "permiso" and not (roots[0] / "cajas" / box / "apertura.key").is_file():
                    shutil.rmtree(roots[0])  # un permiso intacto abrió: se repone la petición pendiente
                    shutil.copytree(pristine, roots[0])
    return sorted(found)


# ------------------------------------------------------------------------------------------------ detectores lentos: ¿las pruebas notan un fallo metido a propósito?
_SWAPS: dict[type, type] = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
                            ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}


def _sites(tree: ast.Module) -> list[tuple[str, ast.AST]]:
    """(función, nodo) de cada condición, en orden estable. El arranque del programa (`__name__`) no es una condición de la app."""
    out: list[tuple[str, ast.AST]] = []

    def walk(node: ast.AST, where: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.ClassDef):
            where = node.name
        flips = isinstance(node, ast.Compare | ast.BoolOp) or (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not))
        if flips and "__name__" not in ast.unparse(node):
            out.append((where, node))
        for child in ast.iter_child_nodes(node):
            walk(child, where)

    walk(tree, "(módulo)")
    return out


def _flip(node: ast.AST) -> None:
    if isinstance(node, ast.Compare):
        node.ops = [_SWAPS[type(op)]() for op in node.ops]
    elif isinstance(node, ast.BoolOp):
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    elif isinstance(node, ast.UnaryOp):
        node.operand = ast.UnaryOp(op=ast.Not(), operand=node.operand)  # `not not x`: la negación desaparece


def condition_mutants(source: str) -> list[tuple[str, str]]:
    """(identificador, fuente mutada). El identificador no depende del número de línea: sobrevive a cambios en otra parte del archivo."""
    seen: collections.Counter[str] = collections.Counter()
    out = []
    for i, (where, node) in enumerate(_sites(ast.parse(source))):
        key = f"{where}: {ast.unparse(node)[:100]}"
        seen[key] += 1
        tree = ast.parse(source)
        _flip(_sites(tree)[i][1])
        out.append((f"{key} #{seen[key]}", ast.unparse(tree)))
    return out


def raise_mutants(source: str) -> list[tuple[str, str]]:
    import mutar_apps

    lines, seen, out = source.splitlines(), collections.Counter(), []
    functions = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)]
    for line, text, mutated in mutar_apps.mutants(source):
        inside = [f for f in functions if f.lineno <= line <= (f.end_lineno or f.lineno)]
        where = max(inside, key=lambda f: f.lineno).name if inside else "(módulo)"
        key = f"{where}: {text[:100] if text != 'raise' else 'raise en ' + lines[line - 2].strip()[:60]}"
        seen[key] += 1
        out.append((f"{key} #{seen[key]}", mutated))
    return out


MUTATORS = {"rechazos": raise_mutants, "condiciones": condition_mutants}


def read_killers() -> dict[str, str]:
    """{punto: prueba que lo detectó la última vez}. Caché local: si falta o miente, solo se tarda más."""
    try:
        data = json.loads((ROOT / KILLERS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, str)} if isinstance(data, dict) else {}


def run_mutants(app: str, todo: list[tuple[str, str]], kind: str, workers: int) -> list[str]:
    """Los puntos de `todo` que las pruebas NO detectan."""
    import mutar_apps

    killers = read_killers()
    keys = [f"{kind} | {app} | {ident}" for ident, _ in todo]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        cached = sorted({killers[k] for k in keys if k in killers and killers[k].startswith(mutar_apps.APPS[app] + "::")})
        sound = {t for t, (ok, _) in zip(cached, pool.map(lambda t: mutar_apps.run(app, None, only=t), cached), strict=True) if ok}
        killers = {k: t for k, t in killers.items() if t in sound}
        results = list(pool.map(lambda key, mutant: mutar_apps.run(app, mutant[1], killers.get(key)), keys, todo))
    killers = read_killers() | {key: test for key, (passed, test) in zip(keys, results, strict=True) if not passed and test}
    (ROOT / KILLERS).write_text(json.dumps(dict(sorted(killers.items())), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return [key for key, (passed, _) in zip(keys, results, strict=True) if passed]


def survivors(kind: str, workers: int) -> list[str]:
    import mutar_apps

    found = []
    for app in APPS:
        mutar_apps.run(app, None)  # la línea base tiene que estar en verde
        todo = MUTATORS[kind]((mutar_apps.ROOT / app).read_text(encoding="utf-8"))
        alive = run_mutants(app, todo, kind, workers)
        print(f"   {kind}, {app}: {len(todo) - len(alive)} de {len(todo)} detectados", flush=True)
        found += alive
    return found


def to_recheck(point: str, before: str, app: str, after: str, pending: list[str]) -> list[tuple[str, str, str]]:
    """(detector, identificador, fuente mutada) para cerrar un punto sin repetir toda la ronda: el propio punto y lo que la reparación haya AÑADIDO."""
    out = []
    for kind, mutate_source in MUTATORS.items():
        old = {ident for ident, _ in mutate_source(before)}
        for ident, mutated in mutate_source(after):
            key = f"{kind} | {app} | {ident}"
            if key == point or (ident not in old and key not in pending):
                out.append((kind, ident, mutated))
    return out


def close(point: str, before_tree: str, workers: int) -> int:
    """Comprueba un punto reparado en segundos. No sustituye a la ronda completa: un cambio puede dejar sin vigilar una condición que no tocó."""
    import mutar_apps

    kind = point.split(" | ", 1)[0]
    if kind not in SLOW:
        print("Ese punto es de un detector rápido: usa «revisar --rapido --apretar».")
        return 2
    pending, alive, gone = read_baseline(), [], True
    for app in APPS:
        now = (ROOT / app).read_text(encoding="utf-8")
        todo = to_recheck(point, _show(ROOT, before_tree, app), app, now, pending)
        if not todo:
            continue
        mutar_apps.run(app, None)
        for each in {k for k, _, _ in todo}:
            batch = [(ident, mutated) for k, ident, mutated in todo if k == each]
            gone &= not any(f"{each} | {app} | {ident}" == point for ident, _ in batch)
            alive += run_mutants(app, batch, each, workers)
    new = [a for a in alive if a != point]
    for finding in new:
        print(f"EMPEORÓ  {finding}")
    if point in alive:
        print(f"Sigue sin detectarse: {point}")
        return 1
    if new:
        return 1
    write_baseline([k for k in pending if k != point])
    print(f"Cerrado{' (la condición ya no existe)' if gone else ''}: {point}. Quedan {len(read_baseline())}.")
    return 0


# ------------------------------------------------------------------------------------------------ trinquete
def compare(known: list[str], now: list[str], probes: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """(nuevos, arreglados), mirando solo los detectores que se ejecutaron."""
    ran = {k for k in known if k.split(" | ", 1)[0] in probes}
    return sorted(set(now) - set(known)), sorted(ran - set(now))


def read_baseline(root: Path | None = None) -> list[str]:
    return json.loads(((root or ROOT) / BASELINE).read_text(encoding="utf-8"))["pendientes"]


def write_baseline(findings: list[str], root: Path | None = None) -> None:
    order = sorted(set(findings), key=lambda f: (PRIORITY.index(f.split(" | ", 1)[0]), f))
    ((root or ROOT) / BASELINE).write_text(json.dumps({"pendientes": order}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def review(args: argparse.Namespace) -> int:
    sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
    probes = tuple(p for p in PRIORITY if not (args.rapido and p in SLOW))
    run = {"hostiles": hostile, "contraseñas": passwords, "pantalla": screen,
           "rechazos": lambda: survivors("rechazos", args.trabajos), "condiciones": lambda: survivors("condiciones", args.trabajos)}
    now: list[str] = []
    with tempfile.TemporaryDirectory() as frozen:  # la ronda lenta mide una sola versión, aunque se siga trabajando mientras
        for folder in ("qce", "examples", "tools/tests"):
            shutil.copytree(ROOT / folder, Path(frozen) / folder, ignore=shutil.ignore_patterns("__pycache__"))
        if not args.rapido:
            import mutar_apps

            mutar_apps.ROOT = Path(frozen)
        for probe in probes:
            got = run[probe]()
            print(f"{probe}: {len(got)} defectos", flush=True)
            now += got
    if args.fijar:
        if (ROOT / BASELINE).exists():
            print(f"{BASELINE} ya existe: el trinquete no se vuelve a fijar, solo se aprieta.")
            return 2
        if args.rapido:
            print("Para fijar la línea base hay que ejecutar todos los detectores.")
            return 2
        write_baseline(now)
        print(f"Línea base fijada: {len(now)} pendientes.")
        return 0
    known = read_baseline()
    new, fixed = compare(known, now, probes)
    for finding in new:
        print(f"EMPEORÓ  {finding}")
    for finding in fixed:
        print(f"arreglado  {finding}")
    if args.apretar and fixed:
        write_baseline([k for k in known if k not in fixed])
    print(f"{len(new)} nuevos, {len(fixed)} arreglados, {len(read_baseline())} pendientes.")
    return 1 if new else 0


def next_item(pending: list[str], diary: str) -> str | None:
    parked = {line.removeprefix("APARCADO: ").split(" — ")[0].strip() for line in diary.splitlines() if line.startswith("APARCADO: ")}
    return next((item for item in pending if item not in parked), None)


# ------------------------------------------------------------------------------------------------ candado
def _git(root: Path, *args: str, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(["git", "-c", "core.quotepath=false", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", timeout=120,
                          env={**os.environ, **(env or {})})
    if done.returncode:
        raise RuntimeError(f"git {args[0]}: {done.stderr.strip()}")
    return done.stdout


def snapshot(root: Path | None = None) -> str:
    """Árbol de git con TODO lo que hay ahora (también lo sin guardar y lo nuevo), sin tocar el índice ni hacer commit."""
    root = root or ROOT
    with tempfile.TemporaryDirectory() as td:
        env = {"GIT_INDEX_FILE": str(Path(td) / "index")}
        _git(root, "read-tree", "HEAD", env=env)
        _git(root, "add", "-A", env=env)
        return _git(root, "write-tree", env=env).strip()


def _show(root: Path, tree: str, path: str) -> str:
    try:
        return _git(root, "show", f"{tree}:{path}")
    except RuntimeError:
        return ""


def _tests(source: str) -> list[str]:
    return [n.name for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]


def lock(before: str, root: Path | None = None) -> list[str]:
    """Las reglas rotas entre la foto `before` y lo que hay ahora. Lista vacía: se puede presentar a una persona."""
    root = root or ROOT
    after, broken = snapshot(root), []
    for row in _git(root, "diff", "--numstat", "--no-renames", before, after).splitlines():
        _, removed, path = row.split("\t", 2)
        if not any(re.fullmatch(p, path) for p in ALLOWED):
            broken.append(f"{path}: fuera de lo que puede tocar quien repara")
            continue
        old, new = _show(root, before, path), _show(root, after, path)
        if removed not in ("0", "-") and any(re.fullmatch(p, path) for p in ONLY_ADDITIONS):
            broken.append(f"{path}: se quitaron o cambiaron {removed} líneas")
        if path == BASELINE:
            gone = json.loads(old)["pendientes"] if old else None
            if gone is None or not new or set(json.loads(new)["pendientes"]) - set(gone):
                broken.append(f"{path}: el trinquete solo puede encoger")
        elif path.startswith("tools/tests/"):
            if not new:
                broken.append(f"{path}: se borró un archivo de pruebas")
                continue
            added = collections.Counter(new.splitlines()) - collections.Counter(old.splitlines())
            for line in added:
                if CHEATS.search(line):
                    broken.append(f"{path}: línea sospechosa de trampa: {line.strip()[:80]}")
            names = _tests(new)
            for name, times in collections.Counter(names).items():
                if times > 1:
                    broken.append(f"{path}: la prueba {name} está dos veces (la segunda tapa a la primera)")
        elif path in APPS:
            count = lambda s: sum(isinstance(n, ast.Raise) for n in ast.walk(ast.parse(s)))
            if count(new) < count(old):
                broken.append(f"{path}: hay menos rechazos que antes ({count(old)} → {count(new)})")
    return broken


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mejora continua de las apps de Q-Sello")
    sub = ap.add_subparsers(dest="cmd", required=True)
    rev = sub.add_parser("revisar")
    rev.add_argument("--rapido", action="store_true")
    how = rev.add_mutually_exclusive_group()
    how.add_argument("--fijar", action="store_true")
    how.add_argument("--apretar", action="store_true")
    rev.add_argument("--trabajos", type=int, default=4)
    sub.add_parser("siguiente")
    done = sub.add_parser("cerrar")
    done.add_argument("punto")
    done.add_argument("--contra", required=True)
    done.add_argument("--trabajos", type=int, default=4)
    sub.add_parser("foto")
    check = sub.add_parser("candado")
    check.add_argument("--contra", required=True)
    check.add_argument("--repo", default=str(ROOT))
    args = ap.parse_args(argv)
    if args.cmd == "revisar":
        return review(args)
    if args.cmd == "cerrar":
        sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
        return close(args.punto, args.contra, args.trabajos)
    if args.cmd == "foto":
        print(snapshot())
        return 0
    if args.cmd == "candado":
        broken = lock(args.contra, Path(args.repo))
        for problem in broken:
            print(f"CANDADO  {problem}")
        print("El candado deja pasar." if not broken else f"El candado lo rechaza: {len(broken)} reglas rotas.")
        return 1 if broken else 0
    diary = ROOT / DIARY
    item = next_item(read_baseline(), diary.read_text(encoding="utf-8") if diary.exists() else "")
    print(item or "No queda nada sin aparcar: toca proponer un detector nuevo.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
