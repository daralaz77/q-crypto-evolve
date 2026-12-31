#!/usr/bin/env python3
"""Q-Sello a distancia: lo mismo que Q-Sello fácil, pero cada persona usa SU ordenador.

Cada persona crea su clave en su equipo y su contraseña nunca sale de él. Entre ellas solo viajan archivos, por donde quieran (correo, memoria USB, mensajería):
  tarjeta   (quién soy)          la manda cada persona guardiana a quien va a guardar el documento
  caja      (el documento sellado) la recibe cada persona guardiana
  petición  (quiero abrir, y por qué)  la manda quien quiere abrir; caduca a los 7 días
  permiso   (mi parte para abrir)      la devuelve otra persona guardiana
Con 2 de 3 se abre en el ordenador de quien pidió. Nadie abre solo.

Para que no se pierda con los años:
  - cada persona puede guardar una copia de sus llaves (cifradas) y recuperarlas en otro ordenador;
  - «sigo aquí»: un aviso firmado de que aún recuerda su contraseña y tiene la caja; las demás lo anotan;
  - cambiar a una persona: con el permiso de otra se vuelve a guardar para tres tarjetas nuevas, sin escribir el documento en claro.
    La caja nueva lleva un aviso firmado de a cuál sustituye: quien la añade ve la antigua marcada, pero puede seguir usándola.
    La caja ANTIGUA sigue abriéndose con 2 de las personas antiguas que la conserven.

Si no pueden hablar, cada PAREJA (quien guarda y una persona guardiana) puede usar en su lugar una FRASE ACORDADA de antes, en persona o
basada en algo que solo ellas saben. La frase nunca viaja: la tarjeta y la caja llevan un sello (scrypt + HMAC) que solo sale bien con ella.
Cada pareja necesita la suya: con una frase de todas, una persona guardiana podría suplantar a otra y abrir sola.

MODO PRÁCTICA. No guardes aquí secretos reales: es un laboratorio sin revisión externa (ver LIMITATIONS.md).
- Los archivos no van firmados por una autoridad: quien los intercepte puede cambiarlos. Por eso cada tarjeta y cada caja tienen un CÓDIGO
  que hay que ESCRIBIR tal como lo lee la otra persona por teléfono o en persona. La app no lo enseña en ese momento.
- Quien guarda el documento lo ve en claro y decide quién puede abrirlo.
- Un permiso dado no se puede retirar. La app borra la llave de un solo uso al abrir, así que aquí no sirve dos veces.
- La app no lleva diario de peticiones atendidas (la herramienta de órdenes sí).

Uso:  .venv/bin/python examples/qsello_distancia.py     (o doble clic en examples/QSelloDistancia.command)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import re
import secrets
import shutil
import sys
import tempfile
import time
import webbrowser
import zipfile
from datetime import date, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import qsello_facil as base  # noqa: E402
from qsello_facil import Friendly, _label  # noqa: E402

from qce.core.atomic import atomic_write  # noqa: E402
from qce.core.encoding import lp  # noqa: E402
from qce.core.errors import AuthenticationFailure, QCEError  # noqa: E402
from qce.core.passphrase import normalize  # noqa: E402
from qce.pqc.hybrid import LEVELS, HybridSigPrivateKey, hybrid_verify  # noqa: E402
from qce.sealed import envelope, keys  # noqa: E402

LEVEL = base.LEVEL
SUITE = envelope.SUITES[LEVEL]
GUARDIANS, QUORUM = base.GUARDIANS, base.QUORUM
REQUEST_LIFE = envelope.MAX_TTL  # 7 días: los archivos viajan por correo y la gente no contesta al momento
BOX_FILES = ("caja.json", "documento.qsel", "emisor.pub")
PENDING = ("apertura.key", "peticion.req", "mia.part")  # mi petición en curso; se borra al abrir
BOX_ID = re.compile(r"[0-9a-f]{16}")
CARD_KEYS = {"tipo", "v", "nombre", "custodia", "firma"}
PERSON_KEYS = {"nombre", "custodia", "firma"}
DEFAULT_ROOT = Path.home() / "QSello-distancia"
IDENTITY_FILES = ("tarjeta.json", "custodia.key", "firma.key")
ALIVE_KEYS = {"tipo", "v", "caja", "fecha", "quien", "firma"}
CTX_ALIVE = b"QSELLO/sigo"  # separa esta firma de cualquier otra hecha con la misma clave
SEEN, REPLACED = "sigo.json", "sustituida"  # recordatorios locales: no protegen nada
REPLACES = "sustituye.json"  # viaja con una caja nueva: quién la volvió a guardar y cuál deja atrás
REPLACE_KEYS = {"tipo", "v", "antigua", "quien", "firma"}
CTX_REPLACE = b"QSELLO/sustituye"
SEALS = "sellos.json"  # viaja con la caja: un sello por cada persona con la que hay frase acordada
META_SEAL = "caja.firma"  # la ficha (nombres y nombre del archivo), firmada con la clave que hizo el sello: nadie la cambia por el camino
CTX_META = b"QSELLO/ficha"
CTX_CARD, CTX_BOX = b"QSELLO/tarjeta-acordada", b"QSELLO/caja-acordada"  # un sello de tarjeta nunca vale como sello de caja
PHRASE_N = keys.SCRYPT_N  # cada intento de adivinar la frase cuesta esto


def _code(data: bytes) -> str:
    """Código corto para comparar en voz alta: 64 bits de la huella, en grupos de cuatro."""
    digits = hashlib.sha256(data).hexdigest()[:16].upper()
    return "-".join(digits[i:i + 4] for i in range(0, 16, 4))


def card_code(person: dict) -> str:
    """Ata el NOMBRE a las claves: si alguien cambia cualquiera de los dos, el código ya no coincide con el de la persona."""
    return _code(lp(person["nombre"].encode()) + lp(bytes.fromhex(person["custodia"])) + lp(bytes.fromhex(person["firma"])))


def box_code(hd: envelope.Header) -> str:
    return _code(hd.digest)


def _same_code(typed: object, real: str) -> bool:
    """El código escrito por una persona: da igual mayúsculas, espacios o guiones, y la O, la I y la L (no existen en un código) valen por 0 y 1."""
    return isinstance(typed, str) and re.sub(r"[\s-]", "", typed.upper()).translate(str.maketrans("OIL", "011")) == real.replace("-", "")


def _mac(phrase: str, salt: bytes, context: bytes, *fields: bytes) -> bytes:
    key = Scrypt(salt=salt, length=32, n=PHRASE_N, r=8, p=1).derive(base._plain(phrase).encode())
    return hmac.digest(key, lp(context) + b"".join(lp(field) for field in fields), "sha256")


def _seal(phrase: str, context: bytes, *fields: bytes) -> dict:
    salt = secrets.token_bytes(16)
    return {"sal": salt.hex(), "mac": _mac(phrase, salt, context, *fields).hex()}


def _is_seal(seal: object) -> bool:
    return (isinstance(seal, dict) and set(seal) == {"sal", "mac"}
            and all(isinstance(v, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", v) for v, n in ((seal["sal"], 32), (seal["mac"], 64))))


def _sealed_with(seal: object, phrase: object, context: bytes, *fields: bytes) -> bool:
    if not (_is_seal(seal) and isinstance(phrase, str) and base._plain(phrase)):
        return False
    return hmac.compare_digest(_mac(phrase, bytes.fromhex(seal["sal"]), context, *fields).hex(), seal["mac"])


def _card_fields(person: dict) -> tuple[bytes, ...]:
    return person["nombre"].encode(), bytes.fromhex(person["custodia"]), bytes.fromhex(person["firma"])


def _new_phrase(phrase: str, name: str) -> str:
    """Quien robe un sello puede probar frases sin conexión: aquí no sirve una palabra ni un nombre."""
    if len(re.findall(r"\w+", phrase)) < 4 or len(base._plain(phrase)) < 16 or base.weak_password(phrase, name):
        raise Friendly("La frase acordada necesita al menos 4 palabras y que no se adivine. Por ejemplo, un recuerdo que solo sepan las dos personas.")
    return phrase


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _download(filename: str, data: bytes) -> dict:
    return {"filename": filename, "data": _b64(data)}


def _slug(name: str) -> str:
    return re.sub(r"[^\w-]+", "-", name).strip("-")[:30] or "persona"


def _is_person(p: object) -> bool:
    if not isinstance(p, dict) or not PERSON_KEYS <= set(p):
        return False
    name, custody, signer = p["nombre"], p["custodia"], p["firma"]
    return (isinstance(name, str) and name == name.strip() and 1 <= len(name) <= 40 and name.isprintable()
            and isinstance(custody, str) and re.fullmatch(f"[0-9a-f]{{{2 * SUITE.pk_len}}}", custody) is not None
            and isinstance(signer, str) and re.fullmatch(f"[0-9a-f]{{{2 * LEVELS[LEVEL].sig_pk_len}}}", signer) is not None)


def read_card(blob: bytes) -> dict:
    try:
        card = json.loads(blob)
    except (ValueError, RecursionError) as exc:
        raise Friendly("Ese archivo no es una tarjeta de Q-Sello.") from exc
    if not (isinstance(card, dict) and set(card) - {"sello"} == CARD_KEYS and card["tipo"] == "qsello-tarjeta" and card["v"] == 1
            and _is_person(card) and ("sello" not in card or _is_seal(card["sello"]))):
        raise Friendly("Ese archivo no es una tarjeta de Q-Sello.")
    return card


# ------------------------------------------------------------------------------------------------ mi tarjeta
def my_card(root: Path) -> dict | None:
    path = root / "yo" / "tarjeta.json"
    return read_card(path.read_bytes()) if path.is_file() else None


def _new_password(password: object, name: str) -> str:
    word = normalize(password) if isinstance(password, str) else ""
    if len(word) < keys.MIN_PASSPHRASE:
        raise Friendly(f"La contraseña necesita al menos {keys.MIN_PASSPHRASE} letras o números. Sirve una frase corta que recuerdes.")
    if reason := base.weak_password(word, name):
        raise Friendly(f"Esa contraseña se adivinaría: {reason}. {base.ADVICE}")
    return word


def create_identity(root: Path, name: object, password: object) -> dict:
    name = _label(name, "Tu nombre")
    word = _new_password(password, name)
    if (root / "yo").exists():
        raise Friendly("Ya tienes tu tarjeta en este ordenador.")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".creando-", dir=root))
    try:
        custody, signer = SUITE.generate(), HybridSigPrivateKey.generate(LEVELS[LEVEL])
        base.together(lambda: keys.save_secret(work / "custodia.key", keys.CUSTODIO, custody.seed(), word, LEVEL),
                      lambda: keys.save_secret(work / "firma.key", keys.EMISOR, signer.seed(), word, LEVEL))
        card = {"tipo": "qsello-tarjeta", "v": 1, "nombre": name, "custodia": custody.public_bytes.hex(), "firma": signer.public_bytes.hex()}
        atomic_write(work / "tarjeta.json", json.dumps(card, ensure_ascii=False).encode(), 0o600)
        work.rename(root / "yo")
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return card


def export_card(root: Path, phrase: object = None) -> dict:
    """Mi tarjeta; con frase acordada va sellada, para que quien la reciba la reconozca sin llamarme."""
    card = my_card(root)
    if card is None:
        raise Friendly("Primero crea tu tarjeta (paso 1).")
    blob = (root / "yo" / "tarjeta.json").read_bytes()
    if isinstance(phrase, str) and phrase.strip():
        sealed = card | {"sello": _seal(_new_phrase(phrase, card["nombre"]), CTX_CARD, *_card_fields(card))}
        blob = json.dumps(sealed, ensure_ascii=False).encode()
    return _download(f"tarjeta-{_slug(card['nombre'])}.qsello-tarjeta", blob)


def unlock_me(root: Path, password: object):
    """(tarjeta, clave de custodia, clave de firma). Cargar las dos es también la comprobación de «aún recuerdo mi contraseña»."""
    card = my_card(root)
    if card is None:
        raise Friendly("Primero crea tu tarjeta (paso 1).")
    if not isinstance(password, str) or not password:
        raise Friendly("Escribe tu contraseña.")
    try:
        (_, custody), (_, signer) = base.together(lambda: keys.load_secret(root / "yo" / "custodia.key", keys.CUSTODIO, password),
                                                  lambda: keys.load_secret(root / "yo" / "firma.key", keys.EMISOR, password))
    except AuthenticationFailure as exc:
        raise Friendly("Esa contraseña no es correcta.") from exc
    return card, SUITE.from_seed(custody), HybridSigPrivateKey.from_seed(signer, LEVELS[LEVEL])


def export_identity(root: Path, password: object) -> dict:
    """Mis llaves siguen cifradas con mi contraseña dentro de la copia. Pide la contraseña para que no la saque quien pase por delante."""
    card, *_ = unlock_me(root, password)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in IDENTITY_FILES:
            z.writestr(name, (root / "yo" / name).read_bytes())
    return _download(f"mis-llaves-{_slug(card['nombre'])}.qsello-llaves", out.getvalue())


def import_identity(root: Path, blob: bytes, password: object) -> dict:
    """Recupera mis llaves en un ordenador que no tenga otras. Comprueba que la contraseña las abre y que son las de la tarjeta."""
    if (root / "yo").exists():
        raise Friendly("Ya tienes una tarjeta en este ordenador: no se sustituye.")
    files = base._unzip_box(blob, IDENTITY_FILES, ())
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".recuperando-", dir=root))
    try:
        (work / "yo").mkdir(mode=0o700)
        for name, data in files.items():
            atomic_write(work / "yo" / name, data, 0o600)
        try:
            card, custody, signer = unlock_me(work, password)
        except (QCEError, ValueError, RecursionError) as exc:
            raise Friendly("La copia de tus llaves está dañada.") from exc
        if custody.public_bytes.hex() != card["custodia"] or signer.public_bytes.hex() != card["firma"]:
            raise Friendly("La copia no es coherente: la tarjeta no corresponde a esas llaves.")
        (work / "yo").rename(root / "yo")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return card


# ------------------------------------------------------------------------------------------------ cajas
def _box_dirs(root: Path) -> list[Path]:
    paths = (root / "cajas").glob("*/caja.json") if (root / "cajas").is_dir() else []
    return sorted(p.parent for p in paths if BOX_ID.fullmatch(p.parent.name))


def _box_dir(root: Path, box: object) -> Path:
    for path in _box_dirs(root):  # la ruta sale del listado, nunca del texto que manda la página
        if path.name == box:
            return path
    raise Friendly("No encuentro esa caja.")


def _load_box(path: Path) -> tuple[dict, bytes, envelope.Header]:
    """La caja comprobada: firma del archivo entero y de la ficha y, además, que sea 2 de 3 con exactamente las personas que dice la lista."""
    raw = (path / "caja.json").read_bytes()
    meta = json.loads(raw.decode("utf-8"))
    if not (isinstance(meta, dict) and set(meta) == {"nombre", "creada", "archivo", "personas"} and isinstance(meta["nombre"], str)
            and 1 <= len(meta["nombre"]) <= 40 and meta["nombre"].isprintable() and isinstance(meta["creada"], str)
            and (meta["archivo"] is None or isinstance(meta["archivo"], str)) and isinstance(meta["personas"], list)
            and len(meta["personas"]) == GUARDIANS and all(_is_person(p) and set(p) == PERSON_KEYS for p in meta["personas"])):
        raise ValueError("ficha de caja dañada")
    sender = keys.load_public(path / "emisor.pub", keys.EMISOR)
    hd, _, _ = envelope.verify_file(path / "documento.qsel", sender)
    data = hd.data
    listed = {envelope.fingerprint(bytes.fromhex(p["custodia"])) for p in meta["personas"]}
    askers = {envelope.fingerprint(bytes.fromhex(p["firma"])) for p in meta["personas"]}
    if (hd.stub or hd.hidden or data["locks"] or len(data["groups"]) != 1 or data["groups"][0]["k"] != QUORUM or len(listed) != GUARDIANS
            or {m["id"] for m in data["groups"][0]["members"]} != listed or set(data["openers"]) != askers):
        raise ValueError("la caja no es 2 de 3 con las personas que dice")
    note = path / META_SEAL
    if note.is_file():  # sin firma solo valen las que YA estaban aquí, de una versión anterior (`import_box` la exige a las que llegan)
        hybrid_verify(sender, lp(hd.digest) + raw, note.read_bytes(), CTX_META, LEVELS[LEVEL])
    return meta, sender, hd


def _open_box_files(root: Path, box: object) -> tuple[Path, dict, bytes, envelope.Header]:
    path = _box_dir(root, box)
    try:
        return (path, *_load_box(path))
    except (QCEError, OSError, ValueError, RecursionError) as exc:
        raise Friendly("Esa caja está dañada. Pide que te la vuelvan a enviar y añádela otra vez.") from exc


def _read_seen(path: Path) -> dict[str, date]:
    try:
        raw = json.loads((path / SEEN).read_text(encoding="utf-8"))
        return {str(who): date.fromisoformat(day) for who, day in raw.items()}
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return {}  # sin registro legible se cuenta desde el día en que se guardó


def _note_seen(path: Path, who: str, day: date) -> None:
    seen = _read_seen(path)
    seen[who] = max(day, seen.get(who, day))  # un aviso antiguo nunca borra uno más reciente
    atomic_write(path / SEEN, json.dumps({w: d.isoformat() for w, d in seen.items()}).encode(), 0o600)


def _describe(path: Path, meta: dict, hd: envelope.Header, card: dict | None) -> dict:
    try:
        born = date.fromisoformat(meta["creada"][:10])
    except ValueError:
        born = None
    seen, people = _read_seen(path), []
    for p in meta["personas"]:
        who = envelope.fingerprint(bytes.fromhex(p["firma"]))
        last = seen.get(who, born)
        days = None if last is None else max(0, (date.today() - last).days)
        people.append({"name": p["nombre"], "code": card_code(p), "days": days, "checked": who in seen,
                       "overdue": days is None or days > base.REVIEW_AFTER})
    me = next((p["nombre"] for p in meta["personas"] if card and p["custodia"] == card["custodia"]), None)
    try:
        replaced = (path / REPLACED).read_text(encoding="utf-8")[:40] or None
    except (OSError, ValueError):
        replaced = None
    return {"id": path.name, "name": meta["nombre"], "created": meta["creada"], "code": box_code(hd), "people": people, "me": me,
            "waiting": (path / "apertura.key").is_file(), "replaced": replaced}


def list_boxes(root: Path) -> tuple[list[dict], list[str]]:
    card, found, damaged = my_card(root), [], []
    for path in _box_dirs(root):
        try:
            meta, _, hd = _load_box(path)
        except (QCEError, OSError, ValueError, RecursionError):
            damaged.append(path.name)
            continue
        found.append(_describe(path, meta, hd, card))
    return found, damaged


def _people(root: Path, cards: list[bytes], proofs: object) -> tuple[list[dict], dict[str, str]]:
    """(las tres personas, {huella de custodia: frase acordada}). Cada tarjeta se reconoce por el código que lee su dueña o por la frase."""
    if len(cards) != GUARDIANS:
        raise Friendly("Hacen falta las tarjetas de 3 personas.")
    read = [read_card(c) for c in cards]
    people = [{k: card[k] for k in ("nombre", "custodia", "firma")} for card in read]
    if len({p["nombre"].casefold() for p in people}) != GUARDIANS:
        raise Friendly("Cada persona necesita un nombre distinto.")
    if len({p["custodia"] for p in people}) != GUARDIANS or len({p["firma"] for p in people}) != GUARDIANS:
        raise Friendly("Hay dos tarjetas de la misma persona: quien tenga las dos partes abriría sola.")
    for person in people:  # una clave con la forma correcta pero inservible se nota aquí, con el nombre de su dueña
        try:
            SUITE.encapsulate(bytes.fromhex(person["custodia"]))
        except (QCEError, ValueError) as exc:
            raise Friendly(f"La tarjeta de {person['nombre']} está dañada. Pídele que te la envíe otra vez.") from exc
    if not isinstance(proofs, list) or len(proofs) != GUARDIANS:
        raise Friendly("Escribe el código que te lee cada persona, o la frase que acordaste con ella.")
    mine, phrases = my_card(root), {}
    for card, person, typed in zip(read, people, proofs, strict=True):
        if mine and (person["custodia"], person["firma"]) == (mine["custodia"], mine["firma"]):
            continue  # es mi propia tarjeta: no hay a quién llamar
        name = person["nombre"]
        if not (isinstance(typed, str) and typed.strip()):
            raise Friendly(f"Escribe el código que te lee {name}, o la frase que acordasteis.")
        if _same_code(typed, card_code(person)):
            continue
        if not _sealed_with(card.get("sello"), typed, CTX_CARD, *_card_fields(person)):
            why = "" if "sello" in card else " Esta tarjeta no lleva frase: si acordasteis una, alguien pudo cambiarla."
            raise Friendly(f"El código o la frase de {name} no coincide.{why} Si no se aclara hablando con {name}, no uses esa tarjeta.")
        phrases[envelope.fingerprint(bytes.fromhex(person["custodia"]))] = typed
    if len({base._plain(p) for p in phrases.values()}) != len(phrases):
        raise Friendly("Cada persona necesita su propia frase: quien conozca una frase repetida podría suplantar a otra y abrir sola.")
    return people, phrases


def _new_box(root: Path, name: str, filename: str | None, people: list[dict], phrases: dict[str, str], seal_into, replaces=None) -> str:
    """Prepara una caja en una carpeta temporal; `seal_into(destino, emisor, grupos, solicitantes)` escribe el documento sellado."""
    sender = HybridSigPrivateKey.generate(LEVELS[LEVEL])  # sirve una vez y no se guarda
    (root / "cajas").mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".creando-", dir=root / "cajas"))
    try:
        keys.save_public(work / "emisor.pub", keys.EMISOR, LEVEL, sender.public_bytes)
        hd = seal_into(work / "documento.qsel", sender, [envelope.Group("guardianes", QUORUM, tuple(bytes.fromhex(p["custodia"]) for p in people))],
                       [bytes.fromhex(p["firma"]) for p in people])
        meta = {"nombre": name, "creada": time.strftime("%Y-%m-%d %H:%M"), "archivo": filename, "personas": people}
        raw = json.dumps(meta, ensure_ascii=False).encode()
        atomic_write(work / "caja.json", raw, 0o600)
        atomic_write(work / META_SEAL, sender.sign(lp(hd.digest) + raw, CTX_META), 0o600)
        if phrases:  # el mismo acuerdo sirve a la vuelta: cada persona reconoce la caja con SU frase
            seals = {who: _seal(phrase, CTX_BOX, hd.digest, who.encode()) for who, phrase in phrases.items()}
            atomic_write(work / SEALS, json.dumps(seals).encode(), 0o600)
        if replaces:
            atomic_write(work / REPLACES, json.dumps(replaces(hd)).encode(), 0o600)
        box = hd.digest.hex()[:16]
        work.rename(root / "cajas" / box)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return box


def create_box(root: Path, name: object, document: bytes, filename: str | None, cards: list[bytes], codes: object) -> str:
    """Sella `document` para las tres personas de las tarjetas. Quien lo guarda no necesita tarjeta propia."""
    name = _label(name, "Nombre de la caja")
    if not 1 <= len(document) <= base.MAX_DOCUMENT:
        raise Friendly("El documento está vacío o pasa de 5 MB.")
    people, phrases = _people(root, cards, codes)
    source = io.BytesIO(document)
    source.size = len(document)  # el documento se sella desde la memoria: no se escribe en claro en el disco
    return _new_box(root, name, Path(filename).name[:120] if filename else None, people, phrases,
                    lambda dst, sender, groups, askers: envelope.seal(source, dst, sender, groups, askers))


def export_box(root: Path, box: object) -> dict:
    path, *_ = _open_box_files(root, box)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in (*BOX_FILES, META_SEAL, REPLACES, SEALS):  # nunca mi petición en curso ni mis claves
            if name in BOX_FILES or (path / name).is_file():
                z.writestr(name, (path / name).read_bytes())
    return _download(f"caja-{path.name[:8]}.qsello-caja", out.getvalue())


def _mark_replaced(root: Path, path: Path, new: envelope.Header) -> None:
    """Si la caja recién añadida dice sustituir a una mía, y lo firma alguien de AQUELLA, la marca. Solo la marca: se puede seguir usando,
    porque una persona sola no debe poder inutilizar la caja de las demás."""
    try:
        note = json.loads((path / REPLACES).read_bytes())
        if not (isinstance(note, dict) and set(note) == REPLACE_KEYS and note["tipo"] == "qsello-sustituye" and note["v"] == 1):
            return
        old_path, meta, _, old = _box_by_digest(root, note["antigua"])
        person = next(p for p in meta["personas"] if envelope.fingerprint(bytes.fromhex(p["firma"])) == note["quien"])
        if old.digest == new.digest:
            return
        hybrid_verify(bytes.fromhex(person["firma"]), lp(old.digest) + lp(new.digest), bytes.fromhex(note["firma"]), CTX_REPLACE, LEVELS[LEVEL])
        atomic_write(old_path / REPLACED, person["nombre"].encode(), 0o600)
    except (Friendly, QCEError, OSError, ValueError, TypeError, KeyError, StopIteration, RecursionError):
        return  # sin aviso, sin la caja antigua o con un aviso que no vale: no se marca nada


def _known_box(root: Path, path: Path, hd: envelope.Header, typed: object) -> bool:
    """¿Es la caja que dice ser? Por el código que me leen o por la frase acordada con quien la guardó."""
    if _same_code(typed, box_code(hd)):
        return True
    card = my_card(root)
    if card is None or not (path / SEALS).is_file():
        return False
    try:
        seals = json.loads((path / SEALS).read_bytes())
    except (ValueError, RecursionError):
        return False
    who = envelope.fingerprint(bytes.fromhex(card["custodia"]))
    return isinstance(seals, dict) and _sealed_with(seals.get(who), typed, CTX_BOX, hd.digest, who.encode())


def import_box(root: Path, blob: bytes, code: object) -> str:
    files = base._unzip_box(blob, BOX_FILES, (META_SEAL, REPLACES, SEALS))
    (root / "cajas").mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".recibiendo-", dir=root / "cajas"))
    try:
        for name, data in files.items():
            atomic_write(work / name, data, 0o600)
        try:
            _, _, hd = _load_box(work)
        except (QCEError, ValueError, RecursionError) as exc:
            raise Friendly("La caja está dañada o no es de fiar: no se ha añadido.") from exc
        if META_SEAL not in files:
            raise Friendly("A esta caja le falta la firma de sus datos: se creó con una versión anterior o alguien se la quitó. "
                           "Pide a quien la creó que la guarde de nuevo.")
        if not _known_box(root, work, hd, code):
            raise Friendly("Escribe el código de la caja que te dice quien la creó, o vuestra frase acordada. "
                           "Si no coincide, no es su caja: no se ha añadido.")
        box = hd.digest.hex()[:16]
        target = root / "cajas" / box
        if target.exists():
            try:
                _load_box(target)
            except (QCEError, OSError, ValueError, RecursionError):
                target.rename(root / "cajas" / f".danada-{box}-{secrets.token_hex(3)}")  # se aparta, no se borra
            else:
                raise Friendly("Esa caja ya está aquí.")
        work.rename(target)
        _mark_replaced(root, target, hd)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return box


# ------------------------------------------------------------------------------------------------ pedir, permitir, abrir
def _member(meta: dict, card: dict) -> None:
    if not any(p["custodia"] == card["custodia"] and p["firma"] == card["firma"] for p in meta["personas"]):
        raise Friendly("Tu tarjeta no está en esta caja.")


def ask_to_open(root: Path, box: object, reason: object, password: object) -> dict:
    """Firma «quiero abrir, por esto» y deja lista mi propia parte. Devuelve la petición que hay que mandar a otra persona."""
    path, meta, sender, _ = _open_box_files(root, box)
    reason = _label(reason, "Motivo", 200)
    card, custody, signer = unlock_me(root, password)
    _member(meta, card)
    sealed, once = path / "documento.qsel", SUITE.generate()  # llave de un solo uso para recibir los permisos
    request = envelope.request_open(sealed, sender, signer, once.public_bytes, reason, REQUEST_LIFE)
    mine = envelope.contribute(sealed, sender, custody, request)
    for name in PENDING:
        (path / name).unlink(missing_ok=True)
    atomic_write(path / "peticion.req", request, 0o600)
    atomic_write(path / "mia.part", mine, 0o600)
    keys.save_secret(path / "apertura.key", keys.CUSTODIO, once.seed(), normalize(password), LEVEL)  # la última: hasta aquí no hay petición en curso
    _note_seen(path, envelope.fingerprint(signer.public_bytes), date.today())
    return _download(f"peticion-de-{_slug(card['nombre'])}.qsello-peticion", request)


def _box_by_digest(root: Path, wanted: object) -> tuple[Path, dict, bytes, envelope.Header]:
    """La caja de la que habla un archivo recibido. El archivo solo sirve para ELEGIR entre las que ya tengo."""
    for path in _box_dirs(root):
        if isinstance(wanted, str) and path.name == wanted[:16]:
            found = _open_box_files(root, path.name)
            if found[3].digest.hex() == wanted:
                return found
    raise Friendly("No tienes la caja de la que habla ese archivo. Añádela primero (paso 3).")


def _box_of(root: Path, blob: bytes) -> tuple[Path, dict, bytes, envelope.Header]:
    try:
        wanted = json.loads(blob)["file"]
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise Friendly("Ese archivo no es una petición de Q-Sello.") from exc
    return _box_by_digest(root, wanted)


def show_request(root: Path, blob: bytes) -> dict:
    """Quién pide, por qué y hasta cuándo, ANTES de pedir ninguna contraseña."""
    _, meta, _, hd = _box_of(root, blob)
    try:
        request = envelope.inspect_request(hd, blob)
    except QCEError as exc:
        raise Friendly(f"No se puede usar esta petición: {exc}.") from exc
    person = next((p for p in meta["personas"] if envelope.fingerprint(bytes.fromhex(p["firma"])) == request.requester), None)
    if person is None:
        raise Friendly("La petición no viene de nadie de esta caja. No des tu permiso.")
    return {"box": meta["nombre"], "boxCode": box_code(hd), "who": person["nombre"], "code": card_code(person), "reason": request.reason,
            "until": time.strftime("%Y-%m-%d %H:%M", time.localtime(request.expires))}


def give_permission(root: Path, blob: bytes, password: object) -> dict:
    info = show_request(root, blob)
    path, meta, sender, _ = _box_of(root, blob)
    card, custody, signer = unlock_me(root, password)
    _member(meta, card)
    if info["who"] == card["nombre"]:
        raise Friendly("Es tu propia petición: el permiso te lo tiene que dar otra persona.")
    try:
        part = envelope.contribute(path / "documento.qsel", sender, custody, blob)
    except QCEError as exc:
        raise Friendly(f"No se pudo dar el permiso: {exc}.") from exc
    _note_seen(path, envelope.fingerprint(signer.public_bytes), date.today())
    return _download(f"permiso-de-{_slug(card['nombre'])}.qsello-permiso", part)


def _quorum(path: Path, permits: list[bytes], password: object) -> tuple[object, list[bytes]]:
    """(llave de un solo uso, participaciones) de mi petición en curso."""
    if not (path / "apertura.key").is_file():
        raise Friendly("Primero pide abrir (paso 4) y manda la petición a otra persona.")
    if not permits:
        raise Friendly("Añade el permiso que te han enviado.")
    if not isinstance(password, str) or not password:
        raise Friendly("Escribe tu contraseña.")
    try:
        _, seed = keys.load_secret(path / "apertura.key", keys.CUSTODIO, password)
    except AuthenticationFailure as exc:
        raise Friendly("Esa contraseña no es correcta.") from exc
    return SUITE.from_seed(seed), [(path / "mia.part").read_bytes(), *permits]


NOT_YET = "Todavía no se abre: hace falta un permiso válido de otra persona, dado para tu petición más reciente."


def _forget_request(path: Path) -> None:
    for name in PENDING:
        try:
            (path / name).unlink(missing_ok=True)
        except OSError:
            pass  # no poder limpiar no impide entregar el resultado


def open_with(root: Path, box: object, permits: list[bytes], password: object) -> dict:
    path, meta, sender, _ = _open_box_files(root, box)
    opener, parts = _quorum(path, permits, password)
    with tempfile.TemporaryDirectory() as td:  # la copia abierta solo existe mientras se envía a la página
        try:
            envelope.open_sealed(path / "documento.qsel", Path(td) / "abierto", sender, opener, parts)
        except QCEError as exc:
            raise Friendly(NOT_YET) from exc
        data = (Path(td) / "abierto").read_bytes()
    _forget_request(path)
    return {"filename": meta["archivo"], "data": _b64(data)}


def reseal_for(root: Path, box: object, permits: list[bytes], password: object, cards: list[bytes], codes: object) -> str:
    """Cambiar de personas: con el mismo quórum que para abrir, se vuelve a sellar para tres tarjetas nuevas sin escribir el claro en disco."""
    path, meta, sender, old = _open_box_files(root, box)
    people, phrases = _people(root, cards, codes)
    opener, parts = _quorum(path, permits, password)
    card, _, signer = unlock_me(root, password)
    _member(meta, card)

    def seal_into(dst: Path, new_sender: HybridSigPrivateKey, groups: list, askers: list[bytes]):
        try:
            return envelope.reseal(path / "documento.qsel", dst, sender, opener, parts, new_sender, groups, askers)[0]
        except QCEError as exc:
            raise Friendly(NOT_YET) from exc

    def replaces(new: envelope.Header) -> dict:
        return {"tipo": "qsello-sustituye", "v": 1, "antigua": old.digest.hex(), "quien": envelope.fingerprint(signer.public_bytes),
                "firma": signer.sign(lp(old.digest) + lp(new.digest), CTX_REPLACE).hex()}

    new = _new_box(root, meta["nombre"], meta["archivo"], people, phrases, seal_into, replaces)
    atomic_write(path / REPLACED, card["nombre"].encode(), 0o600)
    _forget_request(path)
    return new


def remove_box(root: Path, box: object, sure: object) -> None:
    """Quita una caja de ESTE ordenador (p. ej. la sustituida). No afecta a las copias de nadie más."""
    path = next((p for p in _box_dirs(root) if p.name == box), None)  # solo una carpeta que ya es una caja: nunca una ruta recibida
    if path is None:
        raise Friendly("Elige una caja.")
    if sure is not True:
        raise Friendly("Marca la casilla para confirmar que quieres borrarla de este ordenador.")
    path.rename(path.with_name(f".quitada-{secrets.token_hex(4)}"))  # de golpe: tras un corte, la caja está entera o no está
    for leftover in path.parent.glob(".quitada-*"):
        shutil.rmtree(leftover, ignore_errors=True)


def _alive_message(hd: envelope.Header, day: str) -> bytes:
    return lp(hd.digest) + lp(day.encode())


def still_here(root: Path, box: object, password: object) -> dict:
    """«Sigo aquí»: comprueba mi contraseña y mi parte de ESTA caja, y firma la fecha para que las demás lo anoten."""
    path, meta, sender, hd = _open_box_files(root, box)
    card, custody, signer = unlock_me(root, password)
    _member(meta, card)
    sealed = path / "documento.qsel"
    probe = envelope.request_open(sealed, sender, signer, SUITE.generate().public_bytes, "comprobación", 600)
    try:
        envelope.contribute(sealed, sender, custody, probe)  # se descarta: una sola parte no abre nada
    except QCEError as exc:
        raise Friendly("Tu contraseña es correcta, pero la caja está dañada. Pide que te la envíen otra vez.") from exc
    today, who = date.today(), envelope.fingerprint(signer.public_bytes)
    _note_seen(path, who, today)
    notice = {"tipo": "qsello-sigo", "v": 1, "caja": hd.digest.hex(), "fecha": today.isoformat(), "quien": who,
              "firma": signer.sign(_alive_message(hd, today.isoformat()), CTX_ALIVE).hex()}
    return _download(f"sigo-aqui-{_slug(card['nombre'])}.qsello-sigo", json.dumps(notice).encode())


def _check_notice(root: Path, blob: bytes) -> tuple[Path, str, date, str]:
    bad = Friendly("Ese archivo no es un aviso «sigo aquí» válido.")
    try:
        notice = json.loads(blob)
        if not (isinstance(notice, dict) and set(notice) == ALIVE_KEYS and notice["tipo"] == "qsello-sigo" and notice["v"] == 1
                and all(isinstance(notice[k], str) for k in ("caja", "fecha", "quien", "firma"))):
            raise bad
        day, signature = date.fromisoformat(notice["fecha"]), bytes.fromhex(notice["firma"])
    except (ValueError, RecursionError) as exc:
        raise bad from exc
    path, meta, _, hd = _box_by_digest(root, notice["caja"])
    person = next((p for p in meta["personas"] if envelope.fingerprint(bytes.fromhex(p["firma"])) == notice["quien"]), None)
    if person is None:
        raise bad
    try:
        hybrid_verify(bytes.fromhex(person["firma"]), _alive_message(hd, notice["fecha"]), signature, CTX_ALIVE, LEVELS[LEVEL])
    except QCEError as exc:
        raise bad from exc
    if day > date.today() + timedelta(days=1):
        raise Friendly("Ese aviso tiene fecha futura: revisen el reloj de quien lo envió.")
    return path, notice["quien"], day, person["nombre"]


def note_alive(root: Path, blobs: list[bytes]) -> list[str]:
    """Anota los avisos recibidos. Se comprueban TODOS antes de anotar ninguno."""
    if not blobs:
        raise Friendly("Elige el aviso que te enviaron.")
    checked = [_check_notice(root, blob) for blob in blobs]
    for path, who, day, _ in checked:
        _note_seen(path, who, day)
    return [name for *_, name in checked]


# ------------------------------------------------------------------------------------------------ página
def _unb64(value: object) -> bytes:
    return base64.b64decode(str(value), validate=True)


def _unb64_list(value: object, longest: int = 8) -> list[bytes]:
    if not isinstance(value, list) or len(value) > longest:
        raise Friendly("Petición no válida.")
    return [_unb64(v) for v in value]


PAGE = """<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Q-Sello a distancia</title>@STYLE@</head><body>
<h1>Q-Sello a distancia</h1>
<p>Un documento que <b>nadie puede abrir solo</b>. Cada persona usa su ordenador y su contraseña no sale de él.</p>
<p class="aviso">Modo práctica. No pongas aquí secretos reales: es un laboratorio sin revisión externa. Los archivos que se envían no llevan contraseñas, pero alguien podría cambiarlos por el camino: <b>comparen siempre los códigos por teléfono o en persona</b>.</p>

<nav aria-label="¿Qué quieres hacer?"><p><b>¿Qué quieres hacer?</b></p>
<button data-task="card">Mi tarjeta</button>
<button data-task="keep">Guardar un documento</button>
<button data-task="received">Me enviaron una caja</button>
<button data-task="open">Quiero abrir</button>
<button data-task="permit">Me piden permiso</button>
<button data-task="safe">Que no se pierda</button>
<button data-task="all">Verlo todo</button>
<p id="hint" role="status"></p></nav>

<section data-tasks="card" hidden><h2>1. Mi tarjeta (una sola vez)</h2>
<div id="noCard"><label for="myName">Tu nombre</label><input id="myName" maxlength="40">
<label for="p1">Contraseña (mínimo 12; sirve una frase)</label><input id="p1" type="password" autocomplete="new-password">
<label for="p2">Repítela</label><input id="p2" type="password" autocomplete="new-password">
<button id="makeCard">Crear mi tarjeta</button>
<p>¿Ya tenías tarjeta en otro ordenador? Recupérala con la copia de tus llaves.</p>
<label for="keysFile">La copia de mis llaves</label><input id="keysFile" type="file" accept=".qsello-llaves">
<label for="keysPw">Su contraseña</label><input id="keysPw" type="password" autocomplete="off">
<button id="restore">Recuperar mis llaves</button></div>
<div id="hasCard" hidden><p id="cardInfo"></p>
<label for="phrase">¿No podrás llamar? Frase acordada con quien guardará el documento (opcional)</label><input id="phrase" autocomplete="off">
<button id="getCard">Preparar mi tarjeta para enviarla</button>
<label for="pc">¿Aún recuerdas tu contraseña?</label><input id="pc" type="password" autocomplete="off">
<button id="checkMe">Comprobar mi contraseña</button>
<button id="backup">Copia de mis llaves</button>
<p>Si se rompe este ordenador, sin copia pierdes tu parte. Guárdala en otro sitio (una memoria USB). Usa la contraseña de arriba.</p></div>
<div id="cardMsg" class="msg" role="status"></div><div id="cardOut"></div></section>

<section data-tasks="keep" hidden><h2>2. Guardar un documento para tres personas</h2>
<label for="cards">Elige las 3 tarjetas que te han enviado</label><input id="cards" type="file" multiple accept=".qsello-tarjeta">
<p>Para saber que cada tarjeta es suya, escribe el código que te lea por teléfono o en persona (lo ve en su paso 1). Si no podéis hablar,
escribe la frase que acordasteis de antes. <b>Un código que te llegue por el mismo chat que el archivo no prueba nada.</b></p>
<ul id="cardList"></ul>
<label for="name">Nombre de la caja</label><input id="name" maxlength="40" placeholder="Instrucciones de la familia">
<label for="text">Escribe el texto secreto</label><textarea id="text" rows="4"></textarea>
<label for="file">…o elige un archivo (máximo 5 MB)</label><input id="file" type="file">
<button id="create">Guardar con llave</button><div id="createMsg" class="msg" role="status"></div><div id="createOut"></div></section>

<section data-tasks="received" hidden><h2>3. Añadir una caja que me enviaron</h2>
<input id="boxFile" type="file" accept=".qsello-caja">
<label for="boxCode">El código de la caja que te dice quien la creó, o vuestra frase acordada</label><input id="boxCode" autocomplete="off">
<button id="import">Añadir la caja</button>
<div id="importMsg" class="msg" role="status"></div>
<ul id="boxList"></ul><div id="damaged" class="msg error"></div>
<details><summary>Volver a descargar una caja para enviarla</summary>
<label for="sendBox">¿Qué caja?</label><select id="sendBox"></select>
<button id="send">Preparar el archivo</button><div id="sendMsg" class="msg" role="status"></div><div id="sendOut"></div></details></section>

<section data-tasks="open" hidden><h2>4. Quiero abrir una caja</h2>
<label for="askBox">¿Qué caja?</label><select id="askBox"></select>
<label for="reason">¿Para qué?</label><input id="reason" maxlength="200">
<label for="askPw">Tu contraseña</label><input id="askPw" type="password" autocomplete="off">
<button id="ask">Crear la petición</button><div id="askMsg" class="msg" role="status"></div><div id="askOut"></div></section>

<section data-tasks="permit" hidden><h2>5. Me piden permiso</h2>
<label for="reqFile">La petición que me enviaron</label><input id="reqFile" type="file" accept=".qsello-peticion">
<div id="reqInfo" class="aviso" hidden></div>
<label for="permitPw">Tu contraseña (solo si quieres decir que sí)</label><input id="permitPw" type="password" autocomplete="off">
<button id="permit" disabled>Dar mi permiso</button><div id="permitMsg" class="msg" role="status"></div><div id="permitOut"></div></section>

<section data-tasks="open" hidden><h2>6. Ya me dieron permiso: abrir</h2>
<label for="openBox">¿Qué caja?</label><select id="openBox"></select>
<label for="permits">El permiso que me enviaron</label><input id="permits" type="file" multiple accept=".qsello-permiso">
<label for="openPw">Tu contraseña</label><input id="openPw" type="password" autocomplete="off">
<button id="open">Abrir</button><div id="openMsg" class="msg" role="status"></div><div id="openOut"></div>
<details><summary>Alguien ya no está o perdió su contraseña: cambiar de personas</summary>
<p>En vez de abrir, se vuelve a guardar para tres tarjetas. Usa el permiso y la contraseña de arriba.</p>
<label for="newCards">Las 3 tarjetas de ahora</label><input id="newCards" type="file" multiple accept=".qsello-tarjeta">
<p>Escribe el código que te lea cada persona, o la frase que acordaste con ella.</p>
<ul id="newList"></ul>
<button id="reseal">Volver a guardar</button><div id="resealMsg" class="msg" role="status"></div><div id="resealOut"></div></details></section>

<section data-tasks="safe" hidden><h2>7. Que no se pierda</h2>
<p>Si <b>dos personas</b> pierden sus llaves o su contraseña, el documento se pierde para siempre. De vez en cuando, que cada una avise.</p>
<label for="aliveBox">¿Qué caja?</label><select id="aliveBox"></select>
<label for="alivePw">Tu contraseña</label><input id="alivePw" type="password" autocomplete="off">
<button id="alive">Avisar de que sigo aquí</button>
<label for="notices">Avisos que me han enviado</label><input id="notices" type="file" multiple accept=".qsello-sigo">
<button id="seen">Anotarlos</button><div id="aliveMsg" class="msg" role="status"></div><div id="aliveOut"></div>
<details><summary>Quitar una caja de este ordenador</summary>
<p>Sirve para las cajas antiguas o dañadas. No se puede deshacer: solo volvería si alguien te envía otra vez el archivo.</p>
<label for="removeBox">¿Qué caja?</label><select id="removeBox"></select>
<label><input id="removeSure" type="checkbox"> Sé que se borra de este ordenador</label>
<button id="remove">Quitar</button><div id="removeMsg" class="msg" role="status"></div></details></section>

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
const toBase64 = blob => new Promise((ok, bad) => { const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1] || ""); r.onerror = bad; r.readAsDataURL(blob); });
const fromBase64 = data => Uint8Array.from(atob(data), c => c.charCodeAt(0));
function offer(where, file, text) {
  const a = el("a", {textContent: text || "Guardar " + file.filename, download: file.filename});
  a.href = URL.createObjectURL(new Blob([fromBase64(file.data)])); $(where).replaceChildren(a);
}
async function fileData(id, what) {
  const f = $(id).files[0];
  if (!f) throw new Error("Elige primero " + what + ".");
  if (f.size > 5.9 * 1024 * 1024) throw new Error("Ese archivo es demasiado grande.");
  return toBase64(f);
}
function action(button, msg, work) {
  $(button).addEventListener("click", async () => {
    say(msg, "Un momento…", true); $(button).disabled = true; $(button).setAttribute("aria-busy", "true");
    try { say(msg, await work(), true); } catch (e) { say(msg, e.message, false); }
    $(button).disabled = false; $(button).removeAttribute("aria-busy");
  });
}
function ago(p) {
  if (p.days === null) return "sin noticias";
  const t = p.days === 0 ? "hoy" : p.days === 1 ? "ayer" : "hace " + p.days + " días";
  return p.checked ? "dio señales " + t : "sin noticias desde que se guardó (" + t + ")";
}
let task = "";
function show(wanted) {
  task = wanted;
  document.querySelectorAll("section").forEach(s => { s.hidden = !(wanted === "all" || s.dataset.tasks === wanted); });
  document.querySelectorAll("nav button").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.task === wanted)));
}
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => show(b.dataset.task)));
function hint(me, list) {
  const waiting = list.boxes.find(b => b.me && b.waiting);
  if (waiting) return "Pediste abrir «" + waiting.name + "». Cuando te envíen el permiso, pulsa «Quiero abrir».";
  if (list.damaged.length) return "Hay una caja dañada: mira «Me enviaron una caja».";
  const forgotten = list.boxes.find(b => !b.replaced && b.people.filter(p => p.overdue).length > 1);
  if (forgotten) return "Hace mucho que no se sabe de dos personas de «" + forgotten.name + "»: pulsa «Que no se pierda».";
  if (!me && !list.boxes.length) return "Si vas a ser una de las tres personas, empieza por «Mi tarjeta». Si solo vas a guardar el documento, «Guardar un documento».";
  return list.boxes.length ? "Todo en orden." : "Envía tu tarjeta a quien vaya a guardar el documento. Cuando te mande la caja, pulsa «Me enviaron una caja».";
}
async function refresh() {
  const me = (await call("/api/me")).card;
  $("noCard").hidden = !!me; $("hasCard").hidden = !me;
  if (me) $("cardInfo").textContent = me.name + ". Tu código: " + me.code;
  const list = await call("/api/list");
  $("hint").textContent = hint(me, list);
  $("boxList").replaceChildren(...list.boxes.map(b => {
    const item = el("li", {textContent: b.name + " (" + b.created + ")" + (b.replaced ? " — ANTIGUA: " + b.replaced + " la volvió a guardar (si no te lo esperabas, llámale)" : "") + ". Código de la caja: " + b.code +
      ". Pueden abrir 2 de: " + b.people.map(p => p.name).join(", ") + (b.me ? ". Tú eres " + b.me + "." : ". Tú no estás en ella.")});
    const late = b.people.filter(p => p.overdue).map(p => p.name), list = el("ul", {});
    list.append(...b.people.map(p => el("li", {textContent: (p.overdue ? "⚠️ " : p.checked ? "✅ " : "🕓 ") + p.name + ": " + ago(p)})));
    if (!b.replaced) item.append(list);
    if (!b.replaced && late.length > 1) item.append(el("b", {textContent: "Atención: hace mucho que no se sabe de " + late.join(", ") + "."}));
    return item;
  }));
  $("damaged").textContent = list.damaged.length ? "Hay cajas dañadas: " + list.damaged.join(", ") + ". Pide que te las envíen otra vez." : "";
  const all = [...list.boxes].sort((a, b) => !!a.replaced - !!b.replaced), mine = all.filter(b => b.me);
  const broken = list.damaged.map(id => ({id, name: "Caja dañada " + id, created: "no se puede leer"}));
  for (const [id, items] of [["askBox", mine], ["openBox", mine.filter(b => b.waiting)], ["aliveBox", mine], ["sendBox", all], ["removeBox", [...all, ...broken]]]) {
    const chosen = $(id).value;
    $(id).replaceChildren(...items.map(b => el("option", {value: b.id, textContent: b.name + " (" + b.created + ")" + (b.replaced ? " — antigua" : "")})));
    if (items.some(b => b.id === chosen)) $(id).value = chosen;
  }
}
action("makeCard", "cardMsg", async () => {
  if ($("p1").value !== $("p2").value) throw new Error("Las dos contraseñas no son iguales.");
  await call("/api/identity", {name: $("myName").value, password: $("p1").value});
  $("p1").value = ""; $("p2").value = ""; await refresh();
  return "Hecho. Apunta tu contraseña en un sitio seguro: nadie puede recuperarla.";
});
action("getCard", "cardMsg", async () => {
  const phrase = $("phrase").value;
  offer("cardOut", await call("/api/card", {phrase})); $("phrase").value = "";
  return phrase.trim() ? "Lleva vuestra frase. Envíala: quien la reciba escribirá la frase, no hace falta llamar. No escribas la frase en ningún chat."
    : "Envía este archivo a quien vaya a guardar el documento y dile tu código por teléfono o en persona.";
});
action("checkMe", "cardMsg", async () => { await call("/api/check", {password: $("pc").value}); $("pc").value = ""; return "Tu contraseña funciona."; });

function cardPicker(input, list, msg) {
  let data = [], typed = [];
  $(input).addEventListener("change", async () => {
    data = []; typed = []; $(list).replaceChildren(); say(msg, "", true);
    try {
      for (const f of $(input).files) {
        if (f.size > 64 * 1024) throw new Error(f.name + " no es una tarjeta.");
        const one = await toBase64(f), info = await call("/api/readcard", {data: one});
        const item = el("li", {textContent: info.name + (info.mine ? " (tu tarjeta)" : "")});
        const hint = "Código que te lee " + info.name + (info.sealed ? ", o vuestra frase" : "");
        const box = info.mine ? null : el("input", {autocomplete: "off", placeholder: hint, ariaLabel: hint});
        if (box) item.append(box);
        data.push(one); typed.push(box); $(list).append(item);
      }
    } catch (e) { data = []; typed = []; say(msg, e.message, false); }
  });
  return () => {
    if (data.length !== 3) throw new Error("Elige las 3 tarjetas.");
    return {cards: data, codes: typed.map(box => box ? box.value : "")};
  };
}
const createCards = cardPicker("cards", "cardList", "createMsg");
const nextCards = cardPicker("newCards", "newList", "resealMsg");
const readFiles = (id, what) => Promise.all([...$(id).files].map(f => {
  if (f.size > 64 * 1024) throw new Error(f.name + " no es " + what + ".");
  return toBase64(f);
}));
action("create", "createMsg", async () => {
  const people = createCards();
  const f = $("file").files[0];
  if (f && $("text").value) throw new Error("Usa el texto o el archivo, no los dos.");
  if (f && f.size > 5 * 1024 * 1024) throw new Error("El archivo pasa de 5 MB.");
  const data = await toBase64(f || new Blob([$("text").value]));
  const d = await call("/api/create", {name: $("name").value, data, filename: f ? f.name : null, ...people});
  $("text").value = ""; $("file").value = ""; offer("createOut", d.file); await refresh();
  return "Guardado. Envía este archivo a las 3 personas. Diles por teléfono el código de la caja: " + d.code + " (quien tenga frase contigo puede escribir la frase).";
});
action("import", "importMsg", async () => {
  await call("/api/import", {data: await fileData("boxFile", "el archivo de la caja"), code: $("boxCode").value});
  $("boxFile").value = ""; $("boxCode").value = ""; await refresh();
  return "Añadida: comprobado que es su caja.";
});
action("send", "sendMsg", async () => {
  offer("sendOut", await call("/api/export", {id: $("sendBox").value}));
  return "Envía este archivo y di el código de la caja (está en la lista de arriba).";
});
action("ask", "askMsg", async () => {
  offer("askOut", await call("/api/request", {id: $("askBox").value, reason: $("reason").value, password: $("askPw").value}));
  $("askPw").value = ""; await refresh();
  return "Envía este archivo a otra de las tres personas. Vale 7 días. Si creas otra petición, los permisos de esta dejan de servir.";
});
let pendingRequest = null;
$("reqFile").addEventListener("change", async () => {
  pendingRequest = null; $("permit").disabled = true; $("reqInfo").hidden = true; $("permitOut").replaceChildren(); say("permitMsg", "", true);
  try {
    const data = await fileData("reqFile", "la petición"), d = await call("/api/preview", {data});
    $("reqInfo").textContent = d.who + " pide abrir «" + d.box + "». Motivo: " + d.reason + ". Vale hasta " + d.until + ". Código de " + d.who + ": " + d.code +
      ". Antes de decir que sí, llama a " + d.who + " y confirma que lo ha pedido.";
    $("reqInfo").hidden = false; pendingRequest = data; $("permit").disabled = false;
  } catch (e) { say("permitMsg", e.message, false); }
});
action("permit", "permitMsg", async () => {
  if (!pendingRequest) throw new Error("Elige primero la petición.");
  offer("permitOut", await call("/api/permit", {data: pendingRequest, password: $("permitPw").value}));
  $("permitPw").value = "";
  return "Envía este archivo a quien lo pidió. Un permiso dado no se puede retirar.";
});
action("open", "openMsg", async () => {
  $("openOut").replaceChildren();
  const permits = await readFiles("permits", "un permiso");
  const d = await call("/api/open", {id: $("openBox").value, permits, password: $("openPw").value});
  if (d.filename) offer("openOut", d, "Descargar " + d.filename);
  else $("openOut").replaceChildren(el("pre", {textContent: new TextDecoder().decode(fromBase64(d.data))}));
  $("openPw").value = ""; $("permits").value = ""; await refresh();
  return "Abierto.";
});
action("backup", "cardMsg", async () => {
  offer("cardOut", await call("/api/backup", {password: $("pc").value})); $("pc").value = "";
  return "Guarda este archivo fuera de este ordenador. Quien lo tenga puede intentar adivinar tu contraseña.";
});
action("restore", "cardMsg", async () => {
  await call("/api/restore", {data: await fileData("keysFile", "la copia"), password: $("keysPw").value});
  $("keysPw").value = ""; $("keysFile").value = ""; await refresh();
  return "Recuperada. Añade de nuevo tus cajas (paso 3).";
});
action("reseal", "resealMsg", async () => {
  const d = await call("/api/reseal", {id: $("openBox").value, permits: await readFiles("permits", "un permiso"), password: $("openPw").value, ...nextCards()});
  $("openPw").value = ""; $("permits").value = ""; offer("resealOut", d.file); await refresh();
  return "Guardado de nuevo. Envía la caja a las 3 personas (código " + d.code + ") y pide a las de antes que quiten la antigua (paso 7): con 2 de ellas todavía se abre.";
});
action("alive", "aliveMsg", async () => {
  offer("aliveOut", await call("/api/alive", {id: $("aliveBox").value, password: $("alivePw").value})); $("alivePw").value = ""; await refresh();
  return "Tu contraseña funciona y tu parte está entera. Envía este archivo a las otras dos.";
});
action("seen", "aliveMsg", async () => {
  const d = await call("/api/seen", {notices: await readFiles("notices", "un aviso")});
  $("notices").value = ""; await refresh();
  return "Anotado: " + d.names.join(", ") + ".";
});
$("removeBox").addEventListener("change", () => { $("removeSure").checked = false; });
action("remove", "removeMsg", async () => {
  await call("/api/remove", {id: $("removeBox").value, sure: $("removeSure").checked}); $("removeSure").checked = false; await refresh();
  return "Quitada de este ordenador.";
});
refresh().catch(e => say("hint", "Abre la página con la dirección completa que mostró la app.\\n" + e.message, false));
</script></body></html>""".replace("@STYLE@", base.PAGE[base.PAGE.index("<style"):base.PAGE.index("</head>")].replace("</style>", "input[type=checkbox]{width:auto;margin-right:8px}</style>"))


class Handler(base.Handler):
    page = PAGE

    def route(self, body: dict) -> dict | None:
        root, path = self.server.root, self.path
        with self.server.heavy:  # de uno en uno: cada contraseña cuesta 128 MiB y las carpetas no se tocan a la vez
            if path == "/api/me":
                card = my_card(root)
                return {"card": {"name": card["nombre"], "code": card_code(card)} if card else None}
            if path == "/api/identity":
                create_identity(root, body.get("name"), body.get("password"))
                return {}
            if path == "/api/card":
                return export_card(root, body.get("phrase"))
            if path == "/api/check":
                unlock_me(root, body.get("password"))
                return {}
            if path == "/api/backup":
                return export_identity(root, body.get("password"))
            if path == "/api/restore":
                import_identity(root, _unb64(body.get("data")), body.get("password"))
                return {}
            if path == "/api/alive":
                return still_here(root, body.get("id"), body.get("password"))
            if path == "/api/seen":
                return {"names": note_alive(root, _unb64_list(body.get("notices")))}
            if path == "/api/reseal":
                box = reseal_for(root, body.get("id"), _unb64_list(body.get("permits")), body.get("password"), _unb64_list(body.get("cards")),
                                 body.get("codes"))
                _, _, _, hd = _open_box_files(root, box)
                return {"id": box, "code": box_code(hd), "file": export_box(root, box)}
            if path == "/api/remove":
                remove_box(root, body.get("id"), body.get("sure"))
                return {}
            if path == "/api/readcard":
                card = read_card(_unb64(body.get("data")))
                mine = my_card(root)  # el código de otra persona no se enseña: hay que escribir el que ella lee
                return {"name": card["nombre"], "mine": bool(mine and mine["custodia"] == card["custodia"] and mine["firma"] == card["firma"]),
                        "sealed": "sello" in card}
            if path == "/api/create":
                filename = body.get("filename") if isinstance(body.get("filename"), str) else None
                box = create_box(root, body.get("name"), _unb64(body.get("data")), filename, _unb64_list(body.get("cards")), body.get("codes"))
                _, _, _, hd = _open_box_files(root, box)
                return {"id": box, "code": box_code(hd), "file": export_box(root, box)}
            if path == "/api/list":
                boxes, damaged = list_boxes(root)
                return {"boxes": boxes, "damaged": damaged}
            if path == "/api/import":
                return {"id": import_box(root, _unb64(body.get("data")), body.get("code"))}
            if path == "/api/export":
                return export_box(root, body.get("id"))
            if path == "/api/request":
                return ask_to_open(root, body.get("id"), body.get("reason"), body.get("password"))
            if path == "/api/preview":
                return show_request(root, _unb64(body.get("data")))
            if path == "/api/permit":
                return give_permission(root, _unb64(body.get("data")), body.get("password"))
            if path == "/api/open":
                return open_with(root, body.get("id"), _unb64_list(body.get("permits")), body.get("password"))
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Q-Sello a distancia (modo práctica)")
    ap.add_argument("--carpeta", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--puerto", type=int, default=0)
    ap.add_argument("--sin-navegador", action="store_true")
    args = ap.parse_args(argv)
    server = base.Server(args.carpeta, args.puerto, Handler)
    print(f"Q-Sello a distancia está en marcha.\n\n  {server.url}\n\nPara cerrarlo, cierra esta ventana o pulsa Control+C.")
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
