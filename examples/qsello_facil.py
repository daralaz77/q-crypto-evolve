#!/usr/bin/env python3
"""Q-Sello fácil: una página en TU ordenador para probar «un documento que nadie abre solo» sin usar órdenes.

MODO PRÁCTICA. No guardes aquí secretos reales:
- las tres personas escriben su contraseña en el MISMO ordenador, así que quien controle el ordenador puede capturarlas;
- la app hace ella sola los papeles de quien sella, quien pide abrir y quien recibe. Lo que protege el documento son las contraseñas de las personas guardianas;
- es un laboratorio sin revisión externa (ver LIMITATIONS.md).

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
import webbrowser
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


class Friendly(Exception):
    """Un error que se le puede enseñar tal cual a una persona no técnica."""


def _label(value: object, what: str, longest: int = 40) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not 1 <= len(text) <= longest or not text.isprintable():
        raise Friendly(f"{what}: escribe entre 1 y {longest} caracteres.")
    return text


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
        keys.save_secret(work / "solicitante.key", keys.EMISOR, requester.seed(), practice, LEVEL)
        keys.save_secret(work / "apertura.key", keys.CUSTODIO, opener.seed(), practice, LEVEL)
        keys.save_public(work / "emisor.pub", keys.EMISOR, LEVEL, sender.public_bytes)
        keys.save_public(work / "apertura.pub", keys.CUSTODIO, LEVEL, opener.public_bytes)
        members = []
        for i, word in enumerate(words):
            key = envelope.SUITES[LEVEL].generate()
            keys.save_secret(work / f"guardian-{i}.key", keys.CUSTODIO, key.seed(), word, LEVEL)
            members.append(key.public_bytes)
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


def scan_boxes(root: Path) -> tuple[list[dict], list[str]]:
    """(cajas que se pueden usar, identificadores de las dañadas). Una dañada nunca oculta a las demás."""
    found, damaged = [], []
    for path in _box_dirs(root):
        try:
            meta = _meta(path)
        except (OSError, ValueError, RecursionError):
            damaged.append(path.name)
            continue
        found.append({"id": path.name, "name": meta["name"], "guardians": meta["guardians"], "created": meta["created"]})
    return found, damaged


def list_boxes(root: Path) -> list[dict]:
    return scan_boxes(root)[0]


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
    custody = []
    for i, word in sorted(chosen.items()):
        try:
            _, seed = keys.load_secret(path / f"guardian-{i}.key", keys.CUSTODIO, word)
        except AuthenticationFailure as exc:
            raise Friendly(f"La contraseña de {meta['guardians'][i]} no es correcta.") from exc
        custody.append(envelope.SUITES[LEVEL].from_seed(seed))

    practice = (path / "practica.frase").read_text(encoding="utf-8")
    _, seed = keys.load_secret(path / "solicitante.key", keys.EMISOR, practice)
    requester = HybridSigPrivateKey.from_seed(seed, LEVELS[LEVEL])
    _, seed = keys.load_secret(path / "apertura.key", keys.CUSTODIO, practice)
    opener = envelope.SUITES[LEVEL].from_seed(seed)
    sender = keys.load_public(path / "emisor.pub", keys.EMISOR)
    sealed = path / "documento.qsel"
    request = envelope.request_open(sealed, sender, requester, keys.load_public(path / "apertura.pub", keys.CUSTODIO), reason, 600)
    parts = [envelope.contribute(sealed, sender, key, request) for key in custody]
    with tempfile.TemporaryDirectory() as td:  # la copia abierta solo existe mientras se envía a la página
        try:
            envelope.open_sealed(sealed, Path(td) / "abierto", sender, opener, parts)
        except QCEError as exc:
            if len(parts) < QUORUM:
                raise Friendly("No se abre. Con una sola persona no alcanza: hacen falta 2 de las 3.") from exc
            raise Friendly("No se pudo abrir: el archivo sellado o sus claves han cambiado.") from exc
        data = (Path(td) / "abierto").read_bytes()
    return {"filename": meta["filename"], "data": base64.b64encode(data).decode(), "who": [meta["guardians"][i] for i in sorted(chosen)]}


PAGE = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Q-Sello fácil</title><style nonce="@NONCE@">
body{font:17px/1.5 system-ui,sans-serif;max-width:620px;margin:0 auto;padding:16px;color:#1c1c1e;background:#fafafa}
h1{font-size:26px}h2{font-size:20px;margin-top:0}section{background:#fff;border:1px solid #ddd;border-radius:12px;padding:18px;margin:18px 0}
label{display:block;margin:10px 0 4px;font-weight:600}input,textarea,select{width:100%;box-sizing:border-box;font:inherit;padding:8px;border:1px solid #bbb;border-radius:8px}
button{font:inherit;font-weight:600;padding:10px 18px;margin-top:14px;border:0;border-radius:8px;background:#0a5fd1;color:#fff;cursor:pointer}
button:disabled{opacity:.5}.aviso{background:#fff4d6;border:1px solid #e8c56a;border-radius:8px;padding:10px 12px;font-size:15px}
.msg{margin-top:12px;font-weight:600;white-space:pre-wrap}.error{color:#b3261e}.ok{color:#146c2e}pre{white-space:pre-wrap;background:#f0f0f0;padding:10px;border-radius:8px}
</style></head><body>
<h1>Q-Sello fácil</h1>
<p>Guarda un documento que <b>nadie puede abrir solo</b>: hacen falta 2 de 3 personas.</p>
<p class="aviso">Modo práctica. No pongas aquí secretos reales: es un laboratorio sin revisión externa y las tres personas usan el mismo ordenador.</p>

<section><h2>1. Guardar un documento</h2>
<label for="name">Nombre de la caja</label><input id="name" maxlength="40" placeholder="Instrucciones de la familia">
<label for="text">Escribe el texto secreto</label><textarea id="text" rows="4"></textarea>
<label for="file">…o elige un archivo (máximo 5 MB)</label><input id="file" type="file">
<p>Ahora cada persona escribe su nombre y su contraseña, sin que las otras miren. Mínimo 12 letras o números; sirve una frase.</p>
<div id="guardians"></div>
<button id="create">Guardar con llave</button><div id="createMsg" class="msg" role="status"></div></section>

<section><h2>2. Abrir</h2>
<label for="box">¿Qué caja?</label><select id="box"></select><div id="damaged" class="msg error" role="status"></div>
<p>Escriban su contraseña quienes estén presentes. Prueben primero con una sola persona.</p>
<div id="openers"></div>
<label for="reason">¿Para qué se abre?</label><input id="reason" maxlength="200" placeholder="Prueba">
<button id="open">Abrir</button><div id="openMsg" class="msg" role="status"></div><div id="result"></div></section>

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
async function refresh(selected) {
  const list = await call("/api/list");
  boxes = list.boxes;
  $("damaged").textContent = list.damaged.length ? "Hay cajas dañadas que no se muestran. Sus carpetas: " + list.damaged.join(", ") : "";
  $("box").replaceChildren(...boxes.map(b => el("option", {value: b.id, textContent: b.name + " (" + b.created + ")"})));
  if (selected) $("box").value = selected;
  showPeople();
}
$("box").addEventListener("change", showPeople);
const toBase64 = blob => new Promise((ok, bad) => { const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1] || ""); r.onerror = bad; r.readAsDataURL(blob); });
$("create").addEventListener("click", async () => {
  say("createMsg", "Guardando…", true); $("create").disabled = true;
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
  $("create").disabled = false;
});
$("open").addEventListener("click", async () => {
  say("openMsg", "Comprobando…", true); $("result").replaceChildren(); $("open").disabled = true;
  try {
    const people = [0, 1, 2].filter(i => $("op" + i) && $("op" + i).value).map(i => ({index: i, password: $("op" + i).value}));
    const d = await call("/api/open", {id: $("box").value, people, reason: $("reason").value});
    say("openMsg", "Abierto por " + d.who.join(" y ") + ".", true);
    const bytes = Uint8Array.from(atob(d.data), c => c.charCodeAt(0));
    if (d.filename) {
      const a = el("a", {textContent: "Descargar " + d.filename, download: d.filename});
      a.href = URL.createObjectURL(new Blob([bytes])); $("result").append(a);
    } else $("result").append(el("pre", {textContent: new TextDecoder().decode(bytes)}));
    [0, 1, 2].forEach(i => { if ($("op" + i)) $("op" + i).value = ""; });
  } catch (e) { say("openMsg", e.message, false); }
  $("open").disabled = false;
});
refresh().catch(e => say("createMsg", "Abre la página con la dirección completa que mostró la app.\\n" + e.message, false));
</script></body></html>"""


class Server(ThreadingHTTPServer):
    """Un hilo por conexión: una que no envía nada (los navegadores las abren por adelantado) no detiene a las demás."""

    def __init__(self, root: Path, port: int = 0) -> None:
        self.root, self.token = root, secrets.token_urlsafe(24)
        self.heavy = threading.Lock()  # sellar y abrir de uno en uno: cada frase cuesta 128 MiB
        super().__init__(("127.0.0.1", port), Handler)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/#{self.token}"  # tras «#»: el navegador no la envía ni queda en el historial de peticiones


class Handler(BaseHTTPRequestHandler):
    server: Server
    timeout = 30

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
        self._send(200, PAGE.replace("@NONCE@", nonce).encode(), "text/html; charset=utf-8", nonce)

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
            if self.path == "/api/list":
                boxes, damaged = scan_boxes(self.server.root)
                return self._json(200, {"boxes": boxes, "damaged": damaged})
            if self.path == "/api/create":
                data = base64.b64decode(str(body.get("data", "")), validate=True)
                filename = body.get("filename") if isinstance(body.get("filename"), str) else None
                with self.server.heavy:
                    box = create_box(self.server.root, body.get("name"), data, filename, body.get("guardians"))
                return self._json(200, {"id": box, "folder": str(self.server.root / box)})
            if self.path == "/api/open":
                with self.server.heavy:
                    opened = open_box(self.server.root, body.get("id"), body.get("people"), body.get("reason"))
                return self._json(200, opened)
            return self._json(404, {"error": "No existe."})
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
