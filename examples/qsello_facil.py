#!/usr/bin/env python3
"""Q-Sello fácil: una página en TU ordenador para probar «un documento que nadie abre solo» sin usar órdenes.

MODO PRÁCTICA. No guardes aquí secretos reales:
- las tres personas escriben su contraseña en el MISMO ordenador, así que quien controle el ordenador puede capturarlas;
- la app hace ella sola los papeles de quien sella, quien pide abrir y quien recibe. Lo que protege el documento son las contraseñas de las personas guardianas;
- es un laboratorio sin revisión externa (ver LIMITATIONS.md).

Para que no se pierda con el tiempo (dos contraseñas olvidadas o un disco roto lo pierden para siempre):
- cada persona puede comprobar su contraseña sin abrir el documento, y la página avisa de quién lleva más de 6 meses sin hacerlo;
- se puede descargar una copia de la caja y recuperarla después, en este ordenador o en otro.

La página solo escucha en 127.0.0.1, exige una clave de un solo uso que va en la dirección y no escribe las contraseñas en ningún sitio.
Uso:  .venv/bin/python examples/qsello_facil.py        (o doble clic en examples/QSello.command)
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import unicodedata
import webbrowser
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from qce.core.atomic import atomic_write  # noqa: E402
from qce.core.errors import AuthenticationFailure, QCEError  # noqa: E402
from qce.core.passphrase import normalize  # noqa: E402
from qce.pqc.hybrid import LEVELS, HybridSigPrivateKey  # noqa: E402
from qce.sealed import envelope, keys  # noqa: E402

LEVEL = "standard"
GUARDIANS, QUORUM = 3, 2
MAX_DOCUMENT = 5 * 1024 * 1024
MAX_BODY = 8 * 1024 * 1024
BOX_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")
DEFAULT_ROOT = Path.home() / "QSello-practica"
REVIEW_AFTER = 180  # días sin comprobar una contraseña antes de avisar
BOX_FILES = ("caja.json", "documento.qsel", "practica.frase", "solicitante.key", "apertura.key", "emisor.pub", "apertura.pub",
             *(f"guardian-{i}.key" for i in range(GUARDIANS)))
CHECKS = "revisiones.json"  # cuándo comprobó cada persona: es un recordatorio, no protege nada
MAX_SEALED, MAX_SMALL = MAX_DOCUMENT + 512 * 1024, 64 * 1024


class Friendly(Exception):
    """Un error que se le puede enseñar tal cual a una persona no técnica."""


def _label(value: object, what: str, longest: int = 40) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not 1 <= len(text) <= longest or not text.isprintable():
        raise Friendly(f"{what}: escribe entre 1 y {longest} caracteres.")
    return text


# Recorridos de teclado y abecedario, y palabras muy usadas (sin tildes: se comparan ya sin ellas).
_RUNS = ("abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkln", "zxcvbnm", "1qaz2wsx3edc4rfv5tgb", "qazwsxedcrfvtgb", "q1w2e3r4t5y6u7i8o9p0")
_COMMON = ("contrasena", "password", "qwerty", "iloveyou", "teamo", "qsello", "clave", "secreto", "bienvenido", "admin")


def _plain(text: str) -> str:
    """Solo letras y números, en minúsculas y sin tildes."""
    return "".join(c for c in unicodedata.normalize("NFKD", text.casefold()) if c.isalnum())


def weak_password(word: str, name: str = "") -> str | None:
    """Por qué esta contraseña se adivinaría enseguida, o None. Solo descarta lo obvio: no garantiza que las demás sean fuertes."""
    core = _plain(word)
    if core.isdigit():
        return "son solo números (fechas y teléfonos se prueban enseguida)"
    if len(set(core)) < 5:
        return "repite muy pocas letras"
    if (core + core).find(core, 1) < len(core):
        return "es el mismo trozo repetido"
    covered: set[int] = set()
    for run in (*_RUNS, *(r[::-1] for r in _RUNS)):
        for i in range(len(core) - 3):
            if core[i:i + 4] in run:
                covered.update(range(i, i + 4))
    if 2 * len(covered) > len(core):
        return "es un recorrido del teclado o del abecedario"
    rest = core
    for known in (*_COMMON, _plain(name)):
        if len(known) >= 3:
            rest = rest.replace(known, "")
    if rest != core and sum(c.isalpha() for c in rest) < 6:
        return "es una palabra muy usada o el nombre, con poco más"
    typed = word.strip().casefold()
    found = re.fullmatch(r"(?:([^\W\d_]+)\d{2,}|\d{2,}([^\W\d_]+))[^\w\s]{0,2}", word.strip())
    letters = (found.group(1) or found.group(2)) if found else ""
    if letters and (letters.isupper() or sum(c.isupper() for c in letters) <= 2):  # con muchas mayúsculas sueltas parece generada, no escrita
        return "es una sola palabra o nombre con un número (el año, por ejemplo)"
    if not any(c.isspace() for c in typed) and typed.isalpha() and any(known in core for known in _COMMON):
        return "es una expresión muy usada escrita toda junta"
    if {_plain(part) for part in name.split() if len(_plain(part)) >= 3} & {_plain(part) for part in typed.split()}:
        return "lleva tu nombre"
    return None


ADVICE = "Usa una frase de cuatro o más palabras que no tengan que ver entre sí."


def together(*calls):
    """Ejecuta a la vez trabajos que no dependen entre sí (cifrar o abrir claves con contraseña es lo lento, y lo es a propósito: el coste
    de adivinar no cambia). Los resultados, y el primer error, salen en el orden pedido; al volver no queda ninguno a medias."""
    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        futures = [pool.submit(call) for call in calls]
    return [future.result() for future in futures]


def create_box(root: Path, name: object, document: bytes, filename: str | None, guardians: object) -> str:
    """Sella `document` para que hagan falta 2 de 3 personas. Devuelve el identificador de la caja."""
    name = _label(name, "Nombre de la caja")
    if not 1 <= len(document) <= MAX_DOCUMENT:
        raise Friendly("El documento está vacío o pasa de 5 MB.")
    if not isinstance(guardians, list) or len(guardians) != GUARDIANS or not all(isinstance(g, dict) for g in guardians):
        raise Friendly("Hacen falta 3 personas guardianas.")
    names = [_label(g.get("name"), "Nombre de la persona") for g in guardians]
    words = [normalize(w) if isinstance(w := g.get("password"), str) else w for g in guardians]  # la misma frase en otra forma Unicode es la misma
    if len({n.casefold() for n in names}) != GUARDIANS:
        raise Friendly("Cada persona necesita un nombre distinto.")
    if not all(isinstance(w, str) and len(w) >= keys.MIN_PASSPHRASE for w in words):
        raise Friendly(f"Cada contraseña necesita al menos {keys.MIN_PASSPHRASE} letras o números. Sirve una frase corta que recuerdes.")
    for person, word in zip(names, words, strict=True):
        if reason := weak_password(word, person):
            raise Friendly(f"La contraseña de {person} se adivinaría: {reason}. {ADVICE}")
    if len(set(words)) != GUARDIANS:
        raise Friendly("Las tres contraseñas tienen que ser distintas: si se repiten, una sola persona podría abrir.")

    box = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".creando-", dir=root))  # se renombra al final: nunca queda una caja a medias
    try:
        level = LEVELS[LEVEL]
        sender, requester = HybridSigPrivateKey.generate(level), HybridSigPrivateKey.generate(level)
        opener = envelope.SUITES[LEVEL].generate()
        practice = keys.random_passphrase()  # protege las dos claves que la app usa sola; quien tenga la carpeta la tiene: el quórum NO depende de ella
        atomic_write(work / "practica.frase", practice.encode(), 0o600)
        guardian_keys = [envelope.SUITES[LEVEL].generate() for _ in words]
        secrets_to_save = [("solicitante.key", keys.EMISOR, requester.seed(), practice), ("apertura.key", keys.CUSTODIO, opener.seed(), practice),
                           *((f"guardian-{i}.key", keys.CUSTODIO, key.seed(), word) for i, (key, word) in enumerate(zip(guardian_keys, words, strict=True)))]
        together(*(lambda s=s: keys.save_secret(work / s[0], s[1], s[2], s[3], LEVEL) for s in secrets_to_save))
        keys.save_public(work / "emisor.pub", keys.EMISOR, LEVEL, sender.public_bytes)
        keys.save_public(work / "apertura.pub", keys.CUSTODIO, LEVEL, opener.public_bytes)
        members = [key.public_bytes for key in guardian_keys]
        source = io.BytesIO(document)
        source.size = len(document)  # el documento se sella desde la memoria: no se escribe en claro en el disco
        envelope.seal(source, work / "documento.qsel", sender, [envelope.Group("guardianes", QUORUM, tuple(members))], [requester.public_bytes])
        meta = {"name": name, "guardians": names, "filename": Path(filename).name[:120] if filename else None, "created": time.strftime("%Y-%m-%d %H:%M")}
        atomic_write(work / "caja.json", json.dumps(meta, ensure_ascii=False).encode(), 0o600)
        work.rename(root / box)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return box


def _box_dirs(root: Path) -> list[Path]:
    paths = root.glob("*/caja.json") if root.is_dir() else []
    return sorted((p.parent for p in paths if BOX_ID.fullmatch(p.parent.name)), reverse=True)


def _box_dir(root: Path, box: object) -> Path:
    # La ruta sale del listado de la carpeta, nunca del texto que manda la página: el identificador solo sirve para elegir.
    for path in _box_dirs(root):
        if path.name == box:
            return path
    raise Friendly("No encuentro esa caja.")


def _meta(path: Path) -> dict:
    """La ficha de una caja, comprobada: si no tiene la forma esperada es una caja dañada (ValueError)."""
    meta = json.loads((path / "caja.json").read_text(encoding="utf-8"))
    if not (isinstance(meta, dict) and isinstance(meta.get("name"), str) and isinstance(meta.get("created"), str)
            and isinstance(meta.get("guardians"), list) and len(meta["guardians"]) == GUARDIANS and all(isinstance(n, str) for n in meta["guardians"])
            and (meta.get("filename") is None or isinstance(meta["filename"], str))):
        raise ValueError("ficha de caja dañada")
    return meta


def _read_checks(path: Path) -> dict[int, date]:
    try:
        raw = json.loads((path / CHECKS).read_text(encoding="utf-8"))
        return {i: date.fromisoformat(raw[str(i)]) for i in range(GUARDIANS) if str(i) in raw}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}  # sin registro legible se cuenta desde el día en que se guardó


def _record_checks(path: Path, indexes) -> None:
    checks = _read_checks(path) | {i: date.today() for i in indexes}
    atomic_write(path / CHECKS, json.dumps({str(i): d.isoformat() for i, d in checks.items()}).encode(), 0o600)


def _health(path: Path, meta: dict) -> list[dict]:
    """Por cada persona: cuántos días hace que se sabe que su contraseña funciona."""
    try:
        born = date.fromisoformat(meta["created"][:10])
    except ValueError:
        born = None
    checks, out = _read_checks(path), []
    for i, name in enumerate(meta["guardians"]):
        last = checks.get(i, born)
        days = None if last is None else max(0, (date.today() - last).days)
        out.append({"name": name, "days": days, "checked": i in checks, "overdue": days is None or days > REVIEW_AFTER})
    return out


def scan_boxes(root: Path) -> tuple[list[dict], list[str]]:
    """(cajas que se pueden usar, identificadores de las dañadas). Una dañada nunca oculta a las demás."""
    found, damaged = [], []
    for path in _box_dirs(root):
        try:
            meta = _meta(path)
        except (OSError, ValueError, RecursionError):
            damaged.append(path.name)
            continue
        found.append({"id": path.name, "name": meta["name"], "guardians": meta["guardians"], "created": meta["created"], "people": _health(path, meta)})
    return found, damaged


def _request(path: Path, reason: str) -> tuple[bytes, bytes]:
    """(clave pública del emisor, solicitud de apertura firmada). La app hace sola el papel de quien pide abrir."""
    practice = (path / "practica.frase").read_text(encoding="utf-8")
    _, seed = keys.load_secret(path / "solicitante.key", keys.EMISOR, practice)
    requester = HybridSigPrivateKey.from_seed(seed, LEVELS[LEVEL])
    sender = keys.load_public(path / "emisor.pub", keys.EMISOR)
    opener = keys.load_public(path / "apertura.pub", keys.CUSTODIO)
    return sender, envelope.request_open(path / "documento.qsel", sender, requester, opener, reason, 600)


def check_person(root: Path, box: object, index: object, password: object) -> str:
    """Comprueba, sin abrir el documento, que la contraseña de una persona aún sirve y que su parte sigue entera."""
    path = _box_dir(root, box)
    meta = _meta(path)
    if type(index) is not int or not 0 <= index < GUARDIANS or not isinstance(password, str) or not password:
        raise Friendly("Elige tu nombre y escribe tu contraseña.")
    name = meta["guardians"][index]
    try:
        _, seed = keys.load_secret(path / f"guardian-{index}.key", keys.CUSTODIO, password)
    except AuthenticationFailure as exc:
        raise Friendly(f"Esa contraseña no abre la parte de {name}. Prueba otra vez. Si no la recuerdas, abran la caja las otras dos "
                       "personas y guarden el documento en una caja nueva.") from exc
    try:
        sender, request = _request(path, "comprobación de contraseña")
        envelope.contribute(path / "documento.qsel", sender, envelope.SUITES[LEVEL].from_seed(seed), request)  # se descarta: una sola parte no abre nada
    except (QCEError, OSError, ValueError) as exc:
        raise Friendly("La contraseña es correcta, pero la caja está dañada. Recupérenla desde una copia.") from exc
    _record_checks(path, [index])
    return name


def export_box(root: Path, box: object) -> dict:
    """La caja entera en un solo archivo. El documento sigue sellado y las claves de las personas siguen cifradas."""
    path = _box_dir(root, box)
    _meta(path)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in (*BOX_FILES, CHECKS):
            if name != CHECKS or (path / name).is_file():
                z.writestr(name, (path / name).read_bytes())
    return {"filename": f"qsello-copia-{path.name}.zip", "data": base64.b64encode(out.getvalue()).decode()}


def _unzip_box(blob: bytes, required: tuple[str, ...] = BOX_FILES, optional: tuple[str, ...] = (CHECKS,)) -> dict[str, bytes]:
    """Los archivos de una copia: solo los nombres esperados y con tamaño limitado. Nada se extrae a rutas que diga la copia."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            names = z.namelist()
            if len(names) != len(set(names)) or not set(required) <= set(names) <= {*required, *optional}:
                raise Friendly("Ese archivo no es una copia de Q-Sello.")
            files = {}
            for name in names:
                limit = MAX_SEALED if name == "documento.qsel" else MAX_SMALL
                with z.open(name) as member:
                    files[name] = member.read(limit + 1)
                if len(files[name]) > limit:
                    raise Friendly("Esa copia trae un archivo demasiado grande.")
    except (zipfile.BadZipFile, zlib.error, EOFError, ValueError, RuntimeError, NotImplementedError) as exc:  # las dos últimas: cifrado o compresión raros
        raise Friendly("Ese archivo no es una copia de Q-Sello o está dañado.") from exc
    return files


def _same_box(path: Path, files: dict[str, bytes]) -> bool:
    try:
        return all((path / name).read_bytes() == files[name] for name in BOX_FILES)
    except OSError:
        return False


def import_box(root: Path, blob: bytes) -> str:
    """Recupera una copia como caja nueva. Nunca sustituye ni borra una caja que ya exista."""
    files = _unzip_box(blob)
    if any(_same_box(path, files) for path in _box_dirs(root)):
        raise Friendly("Esa caja ya está aquí.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".recuperando-", dir=root))
    try:
        for name, data in files.items():
            atomic_write(work / name, data, 0o600)
        try:
            _meta(work)
            envelope.verify_file(work / "documento.qsel", keys.load_public(work / "emisor.pub", keys.EMISOR))
        except (QCEError, ValueError, RecursionError) as exc:
            raise Friendly("La copia está dañada: no se ha recuperado nada.") from exc
        box = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
        work.rename(root / box)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return box


def open_box(root: Path, box: object, people: object, reason: object) -> dict:
    """Intenta abrir con las contraseñas dadas. Con menos de 2 personas es la BIBLIOTECA quien se niega, no un `if` de esta app."""
    path = _box_dir(root, box)
    meta = _meta(path)
    reason = _label(reason, "Motivo", 200)
    if not isinstance(people, list) or not people or not all(isinstance(p, dict) for p in people):
        raise Friendly("Escribe la contraseña de al menos una persona.")
    chosen = {}
    for p in people:
        i, word = p.get("index"), p.get("password")
        if type(i) is not int or not 0 <= i < GUARDIANS or not isinstance(word, str):
            raise Friendly("Persona desconocida.")
        chosen[i] = word
    def guardian(i: int, word: str):
        try:
            _, seed = keys.load_secret(path / f"guardian-{i}.key", keys.CUSTODIO, word)
        except AuthenticationFailure as exc:
            raise Friendly(f"La contraseña de {meta['guardians'][i]} no es correcta.") from exc
        return envelope.SUITES[LEVEL].from_seed(seed)

    def own_key():
        practice = (path / "practica.frase").read_text(encoding="utf-8")
        return envelope.SUITES[LEVEL].from_seed(keys.load_secret(path / "apertura.key", keys.CUSTODIO, practice)[1])

    *custody, opener, (sender, request) = together(*(lambda i=i, word=word: guardian(i, word) for i, word in sorted(chosen.items())),
                                                   own_key, lambda: _request(path, reason))
    sealed = path / "documento.qsel"
    parts = [envelope.contribute(sealed, sender, key, request) for key in custody]
    with tempfile.TemporaryDirectory() as td:  # la copia abierta solo existe mientras se envía a la página
        try:
            envelope.open_sealed(sealed, Path(td) / "abierto", sender, opener, parts)
        except QCEError as exc:
            if len(parts) < QUORUM:
                raise Friendly("No se abre. Con una sola persona no alcanza: hacen falta 2 de las 3.") from exc
            raise Friendly("No se pudo abrir: el archivo sellado o sus claves han cambiado.") from exc
        data = (Path(td) / "abierto").read_bytes()
    try:
        _record_checks(path, chosen)  # si abrieron, sus contraseñas funcionan
    except OSError:
        pass  # un recordatorio que no se puede apuntar no impide entregar el documento
    return {"filename": meta["filename"], "data": base64.b64encode(data).decode(), "who": [meta["guardians"][i] for i in sorted(chosen)]}


PAGE = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Q-Sello fácil</title><style nonce="@NONCE@">
body{font:17px/1.5 system-ui,sans-serif;max-width:620px;margin:0 auto;padding:16px;color:#1c1c1e;background:#fafafa}
h1{font-size:26px}h2{font-size:20px;margin-top:0}section{background:#fff;border:1px solid #ddd;border-radius:12px;padding:18px;margin:18px 0}
label{display:block;margin:10px 0 4px;font-weight:600}input,textarea,select{width:100%;box-sizing:border-box;font:inherit;padding:8px;border:1px solid #bbb;border-radius:8px}
button{font:inherit;font-weight:600;padding:10px 18px;margin-top:14px;border:0;border-radius:8px;background:#0a5fd1;color:#fff;cursor:pointer}
button:disabled{opacity:.5}.aviso{background:#fff4d6;border:1px solid #e8c56a;border-radius:8px;padding:10px 12px;font-size:15px}
.msg{margin-top:12px;font-weight:600;white-space:pre-wrap}.error{color:#b3261e}.ok{color:#146c2e}pre{white-space:pre-wrap;background:#f0f0f0;padding:10px;border-radius:8px}
:root{color-scheme:light dark}
nav button{margin:0 6px 6px 0;background:transparent;color:#0a5fd1;border:2px solid #0a5fd1}
nav button[aria-pressed=true]{background:#0a5fd1;color:#fff}
button[aria-busy=true]::after{content:"";display:inline-block;width:11px;height:11px;margin-left:8px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:giro .7s linear infinite}
@keyframes giro{to{transform:rotate(360deg)}}
@media (prefers-color-scheme:dark){body{background:#121214;color:#ececf0}section{background:#1c1c1f;border-color:#3a3a3e}
input,textarea,select{background:#121214;color:#ececf0;border:1px solid #55555a}.aviso{background:#3a3117;border-color:#6e5a1c}.error{color:#ff8a80}.ok{color:#7ddc8f}
pre{background:#28282c}a{color:#8ab8ff}nav button{color:#8ab8ff;border-color:#8ab8ff}}
</style></head><body>
<h1>Q-Sello fácil</h1>
<p>Guarda un documento que <b>nadie puede abrir solo</b>: hacen falta 2 de 3 personas.</p>
<p class="aviso">Modo práctica. No pongas aquí secretos reales: es un laboratorio sin revisión externa y las tres personas usan el mismo ordenador.</p>

<nav aria-label="¿Qué quieres hacer?"><p><b>¿Qué quieres hacer?</b></p>
<button data-task="keep">Guardar un documento</button>
<button data-task="open">Abrir</button>
<button data-task="safe">Que no se pierda</button>
<button data-task="all">Verlo todo</button>
<p id="hint" role="status"></p></nav>

<section data-tasks="keep" hidden><h2>1. Guardar un documento</h2>
<label for="name">Nombre de la caja</label><input id="name" maxlength="40" placeholder="Instrucciones de la familia">
<label for="text">Escribe el texto secreto</label><textarea id="text" rows="4"></textarea>
<label for="file">…o elige un archivo (máximo 5 MB)</label><input id="file" type="file">
<p>Ahora cada persona escribe su nombre y su contraseña, sin que las otras miren. Mínimo 12 letras o números; sirve una frase.</p>
<div id="guardians"></div>
<button id="create">Guardar con llave</button><div id="createMsg" class="msg" role="status"></div></section>

<section data-tasks="open" hidden><h2>2. Abrir</h2>
<label for="box">¿Qué caja?</label><select id="box"></select><div id="damaged" class="msg error" role="status"></div>
<p>Escriban su contraseña quienes estén presentes. Prueben primero con una sola persona.</p>
<div id="openers"></div>
<label for="reason">¿Para qué se abre?</label><input id="reason" maxlength="200" placeholder="Prueba">
<button id="open">Abrir</button><div id="openMsg" class="msg" role="status"></div><div id="result"></div></section>

<section data-tasks="safe" hidden><h2>3. Que no se pierda</h2>
<p>Si <b>dos personas</b> olvidan su contraseña, o se rompe este ordenador, el documento se pierde para siempre.</p>
<label for="boxr">¿Qué caja?</label><select id="boxr"></select>
<ul id="health"></ul><p id="advice"></p>
<p>Cada persona, a solas, puede comprobar que aún recuerda la suya. El documento no se abre.</p>
<label for="who">¿Quién eres?</label><select id="who"></select>
<label for="mine">Tu contraseña</label><input id="mine" type="password" autocomplete="off">
<button id="check">Comprobar mi contraseña</button><div id="checkMsg" class="msg" role="status"></div>
<p>Guarda una copia en otro sitio (una memoria USB, otro ordenador). Quien tenga la copia puede intentar adivinar las contraseñas: cuídala como al documento.</p>
<button id="export">Descargar copia</button><div id="exportMsg" class="msg" role="status"></div>
<label for="copy">Recuperar una copia</label><input id="copy" type="file" accept=".zip">
<button id="import">Recuperar</button><div id="importMsg" class="msg" role="status"></div></section>

<script nonce="@NONCE@">
const token = location.hash.slice(1);
const $ = id => document.getElementById(id);
const el = (tag, props) => Object.assign(document.createElement(tag), props);
async function call(path, body) {
  const r = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json", "X-QSello-Token": token}, body: JSON.stringify(body || {})});
  const d = await r.json().catch(() => ({error: "La app no respondió. ¿Sigue abierta la ventana que la arrancó?"}));
  if (!r.ok) throw new Error(d.error || "Algo salió mal.");
  return d;
}
function say(id, text, ok) { $(id).textContent = text; $(id).className = "msg " + (ok ? "ok" : "error"); }
for (let i = 0; i < 3; i++) {
  $("guardians").append(el("label", {textContent: "Persona " + (i + 1) + ": nombre"}), el("input", {id: "gn" + i, maxLength: 40}),
    el("label", {textContent: "Contraseña"}), el("input", {id: "gp" + i, type: "password", autocomplete: "new-password"}),
    el("label", {textContent: "Repítela"}), el("input", {id: "gr" + i, type: "password", autocomplete: "new-password"}));
}
let boxes = [];
function showPeople() {
  const b = boxes.find(x => x.id === $("box").value);
  $("openers").replaceChildren();
  (b ? b.guardians : []).forEach((n, i) => $("openers").append(el("label", {textContent: "Contraseña de " + n}), el("input", {id: "op" + i, type: "password", autocomplete: "off"})));
}
function ago(p) {
  if (p.days === null) return "sin comprobar";
  const t = p.days === 0 ? "hoy" : p.days === 1 ? "ayer" : "hace " + p.days + " días";
  return p.checked ? "comprobada " + t : "sin comprobar desde que se guardó (" + t + ")";
}
function showHealth() {
  const b = boxes.find(x => x.id === $("boxr").value), people = b ? b.people : [];
  $("health").replaceChildren(...people.map(p => el("li", {textContent: (p.overdue ? "⚠️ " : p.checked ? "✅ " : "🕓 ") + p.name + ": " + ago(p)})));
  const me = $("who").value;
  $("who").replaceChildren(...people.map((p, i) => el("option", {value: i, textContent: p.name})));
  if (me) $("who").value = me;
  const late = people.filter(p => p.overdue).map(p => p.name);
  $("advice").textContent = !b ? "" : !late.length ? "Al día."
    : late.length === 1 ? "Conviene que " + late[0] + " compruebe su contraseña."
    : "Atención: hace mucho que no se comprueban las de " + late.join(", ") + ". Háganlo pronto.";
}
function download(box, filename, bytes, text) {
  const a = el("a", {textContent: text, download: filename});
  a.href = URL.createObjectURL(new Blob([bytes])); $(box).append(a);
  return a;
}
const fromBase64 = data => Uint8Array.from(atob(data), c => c.charCodeAt(0));
function show(wanted) {
  document.querySelectorAll("section").forEach(s => { s.hidden = !(wanted === "all" || s.dataset.tasks === wanted); });
  document.querySelectorAll("nav button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.task === wanted)));
}
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => show(b.dataset.task)));
function hint(list) {
  if (list.damaged.length) return "Hay una caja dañada: mira el aviso en «Abrir».";
  if (!list.boxes.length) return "Empieza por «Guardar un documento». Si traes una copia de otro ordenador, recupérala en «Que no se pierda».";
  const late = list.boxes.find(b => b.people.filter(p => p.overdue).length > 1);
  if (late) return "Hace mucho que no se comprueban las contraseñas de «" + late.name + "»: pulsa «Que no se pierda».";
  return "Todo en orden. Para leer un documento, pulsa «Abrir».";
}
async function refresh(selected) {
  const list = await call("/api/list");
  boxes = list.boxes;
  $("hint").textContent = hint(list);
  $("damaged").textContent = list.damaged.length ? "Hay cajas dañadas que no se muestran. Sus carpetas: " + list.damaged.join(", ") : "";
  $("box").replaceChildren(...boxes.map(b => el("option", {value: b.id, textContent: b.name + " (" + b.created + ")"})));
  if (selected) $("box").value = selected;
  showPeople();
  const reviewing = selected || $("boxr").value;
  $("boxr").replaceChildren(...boxes.map(b => el("option", {value: b.id, textContent: b.name + " (" + b.created + ")"})));
  if (boxes.some(b => b.id === reviewing)) $("boxr").value = reviewing;
  showHealth();
}
$("box").addEventListener("change", showPeople);
$("boxr").addEventListener("change", () => { say("checkMsg", "", true); $("who").value = "0"; showHealth(); });
const toBase64 = blob => new Promise((ok, bad) => { const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1] || ""); r.onerror = bad; r.readAsDataURL(blob); });
$("create").addEventListener("click", async () => {
  say("createMsg", "Guardando…", true); $("create").disabled = true; $("create").setAttribute("aria-busy", "true");
  try {
    const f = $("file").files[0];
    if (f && $("text").value) throw new Error("Usa el texto o el archivo, no los dos.");
    if (f && f.size > 5 * 1024 * 1024) throw new Error("El archivo pasa de 5 MB.");
    const guardians = [0, 1, 2].map(i => {
      if ($("gp" + i).value !== $("gr" + i).value) throw new Error("Las dos contraseñas de la persona " + (i + 1) + " no son iguales.");
      return {name: $("gn" + i).value, password: $("gp" + i).value};
    });
    const data = await toBase64(f || new Blob([$("text").value]));
    const d = await call("/api/create", {name: $("name").value, data, filename: f ? f.name : null, guardians});
    [0, 1, 2].forEach(i => { $("gp" + i).value = ""; $("gr" + i).value = ""; });
    $("text").value = ""; $("file").value = "";
    say("createMsg", "Guardado. Ahora hacen falta 2 de las 3 personas para abrirlo.\\nCarpeta: " + d.folder, true);
    await refresh(d.id);
  } catch (e) { say("createMsg", e.message, false); }
  $("create").disabled = false; $("create").removeAttribute("aria-busy");
});
$("open").addEventListener("click", async () => {
  say("openMsg", "Comprobando…", true); $("result").replaceChildren(); $("open").disabled = true; $("open").setAttribute("aria-busy", "true");
  try {
    const people = [0, 1, 2].filter(i => $("op" + i) && $("op" + i).value).map(i => ({index: i, password: $("op" + i).value}));
    const d = await call("/api/open", {id: $("box").value, people, reason: $("reason").value});
    say("openMsg", "Abierto por " + d.who.join(" y ") + ".", true);
    const bytes = fromBase64(d.data);
    if (d.filename) download("result", d.filename, bytes, "Descargar " + d.filename);
    else $("result").append(el("pre", {textContent: new TextDecoder().decode(bytes)}));
    [0, 1, 2].forEach(i => { if ($("op" + i)) $("op" + i).value = ""; });
    await refresh();
  } catch (e) { say("openMsg", e.message, false); }
  $("open").disabled = false; $("open").removeAttribute("aria-busy");
});
$("check").addEventListener("click", async () => {
  say("checkMsg", "Comprobando…", true); $("check").disabled = true; $("check").setAttribute("aria-busy", "true");
  try {
    const d = await call("/api/check", {id: $("boxr").value, index: Number($("who").value), password: $("mine").value});
    await refresh($("boxr").value);
    say("checkMsg", d.name + ": tu contraseña funciona y tu parte está entera.", true);
  } catch (e) { say("checkMsg", e.message, false); }
  $("mine").value = ""; $("check").disabled = false; $("check").removeAttribute("aria-busy");
});
$("export").addEventListener("click", async () => {
  say("exportMsg", "Preparando…", true);
  try {
    const d = await call("/api/export", {id: $("boxr").value});
    say("exportMsg", "", true);
    download("exportMsg", d.filename, fromBase64(d.data), "Guardar " + d.filename).click();
  } catch (e) { say("exportMsg", e.message, false); }
});
$("import").addEventListener("click", async () => {
  say("importMsg", "Recuperando…", true); $("import").disabled = true; $("import").setAttribute("aria-busy", "true");
  try {
    const f = $("copy").files[0];
    if (!f) throw new Error("Elige primero el archivo de la copia.");
    if (f.size > 5.9 * 1024 * 1024) throw new Error("Ese archivo es demasiado grande para ser una copia.");
    const d = await call("/api/import", {data: await toBase64(f)});
    $("copy").value = "";
    await refresh(d.id);
    say("importMsg", "Recuperada. Conviene que cada persona compruebe ahora su contraseña.", true);
  } catch (e) { say("importMsg", e.message, false); }
  $("import").disabled = false; $("import").removeAttribute("aria-busy");
});
refresh().catch(e => say("hint", "Abre la página con la dirección completa que mostró la app.\\n" + e.message, false));
</script></body></html>"""


class Server(ThreadingHTTPServer):
    """Un hilo por conexión: una que no envía nada (los navegadores las abren por adelantado) no detiene a las demás."""

    def __init__(self, root: Path, port: int = 0, handler: type[BaseHTTPRequestHandler] | None = None) -> None:
        self.root, self.token = root, secrets.token_urlsafe(24)
        self.heavy = threading.Lock()  # sellar y abrir de uno en uno: cada frase cuesta 128 MiB
        super().__init__(("127.0.0.1", port), handler or Handler)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/#{self.token}"  # tras «#»: el navegador no la envía ni queda en el historial de peticiones


class Handler(BaseHTTPRequestHandler):
    server: Server
    timeout = 30
    page = PAGE

    def log_message(self, *_args) -> None:  # nada de registros: las peticiones llevan contraseñas
        pass

    def _send(self, status: int, body: bytes, kind: str, nonce: str = "") -> None:
        self.send_response(status)
        policy = "default-src 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        if nonce:
            policy += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", policy)):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _local(self) -> bool:  # frena el «DNS rebinding»: otra web no puede hablar con esta app con su propio nombre
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self) -> None:
        if not self._local() or self.path != "/":
            return self._json(404, {"error": "No existe."})
        nonce = secrets.token_urlsafe(16)
        self._send(200, self.page.replace("@NONCE@", nonce).encode(), "text/html; charset=utf-8", nonce)

    def route(self, body: dict) -> dict | None:
        """La respuesta a una petición ya autenticada, o None si la ruta no existe."""
        if self.path == "/api/list":
            boxes, damaged = scan_boxes(self.server.root)
            return {"boxes": boxes, "damaged": damaged}
        if self.path == "/api/create":
            data = base64.b64decode(str(body.get("data", "")), validate=True)
            filename = body.get("filename") if isinstance(body.get("filename"), str) else None
            with self.server.heavy:
                box = create_box(self.server.root, body.get("name"), data, filename, body.get("guardians"))
            return {"id": box, "folder": str(self.server.root / box)}
        if self.path == "/api/open":
            with self.server.heavy:
                opened = open_box(self.server.root, body.get("id"), body.get("people"), body.get("reason"))
            return opened
        if self.path == "/api/check":
            with self.server.heavy:
                name = check_person(self.server.root, body.get("id"), body.get("index"), body.get("password"))
            return {"name": name}
        if self.path == "/api/export":
            return export_box(self.server.root, body.get("id"))
        if self.path == "/api/import":
            data = base64.b64decode(str(body.get("data", "")), validate=True)
            with self.server.heavy:
                box = import_box(self.server.root, data)
            return {"id": box}
        return None

    def do_POST(self) -> None:
        token = self.headers.get("X-QSello-Token", "")
        if not self._local() or not secrets.compare_digest(token.encode(), self.server.token.encode()):
            return self._json(403, {"error": "Abre la página con la dirección completa que mostró la app."})
        try:
            size = int(self.headers.get("Content-Length", ""))
            if not 0 <= size <= MAX_BODY:
                raise Friendly("El documento pasa de 5 MB.")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise Friendly("Petición no válida.")
            out = self.route(body)
            return self._json(404, {"error": "No existe."}) if out is None else self._json(200, out)
        except Friendly as exc:
            return self._json(400, {"error": str(exc)})
        except (QCEError, OSError, ValueError, KeyError, RecursionError):  # sin detalles internos en la página
            return self._json(400, {"error": "No se pudo completar. La caja puede estar dañada."})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Q-Sello fácil (modo práctica, solo en este ordenador)")
    ap.add_argument("--carpeta", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--puerto", type=int, default=0)
    ap.add_argument("--sin-navegador", action="store_true")
    args = ap.parse_args(argv)
    server = Server(args.carpeta, args.puerto)
    print(f"Q-Sello fácil está en marcha.\n\n  {server.url}\n\nPara cerrarlo, cierra esta ventana o pulsa Control+C.")
    if not args.sin_navegador:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrado.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
