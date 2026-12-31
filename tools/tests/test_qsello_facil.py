"""Q-Sello fácil: 2 de 3 abren, 1 no, y la página local no atiende a quien no tiene la clave de la dirección."""
import base64
import http.client
import importlib.util
import io
import json
import random
import re
import secrets
import shutil
import socket
import string
import threading
import time
import unicodedata
import urllib.request
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("qsello_facil", Path(__file__).resolve().parents[2] / "examples" / "qsello_facil.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

DOCUMENT = "Instrucciones: la llave está en el cajón. ñ".encode()


def people(names=("Ana", "Bea", "Carla")):
    return [{"name": n, "password": secrets.token_urlsafe(12)} for n in names]


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    root, crew = tmp_path_factory.mktemp("cajas"), people()
    return root, crew, app.create_box(root, "Familia", DOCUMENT, None, crew)


def give(crew, *indexes):
    return [{"index": i, "password": crew[i]["password"]} for i in indexes]


@pytest.mark.parametrize("pair", [(0, 1), (0, 2), (1, 2), (0, 1, 2)])
def test_two_or_three_people_open_the_same_document(box, pair):
    root, crew, ident = box
    out = app.open_box(root, ident, give(crew, *pair), "prueba")
    assert base64.b64decode(out["data"]) == DOCUMENT and out["who"] == [crew[i]["name"] for i in pair]


@pytest.mark.parametrize("who", [(0,), (1,), (2,), (1, 1)])
def test_one_person_alone_never_opens_not_even_repeated(box, who):
    root, crew, ident = box
    with pytest.raises(app.Friendly, match="hacen falta 2"):
        app.open_box(root, ident, give(crew, *who), "prueba")


def test_a_wrong_password_names_the_person_and_opens_nothing(box):
    root, crew, ident = box
    bad = [give(crew, 0)[0], {"index": 1, "password": secrets.token_urlsafe(12)}]
    with pytest.raises(app.Friendly, match="Bea no es correcta"):
        app.open_box(root, ident, bad, "prueba")


def test_the_folder_never_holds_the_document_or_a_password_in_clear(box):
    root, crew, ident = box
    blob = b"".join(p.read_bytes() for p in (root / ident).iterdir())
    assert DOCUMENT not in blob and not any(c["password"].encode() in blob for c in crew)
    assert all(p.stat().st_mode & 0o077 == 0 for p in (root / ident).iterdir() if p.suffix != ".pub")


@pytest.mark.parametrize("change,message", [
    (lambda c: c[1].update(password=c[0]["password"]), "distintas"),
    (lambda c: c[1].update(password="corta"), "al menos"),
    (lambda c: c[1].update(name="ana"), "distinto"),
    (lambda c: c.pop(), "3 personas"),
])
def test_bad_setups_are_refused_and_leave_nothing_behind(tmp_path, change, message):
    crew = people()
    change(crew)
    with pytest.raises(app.Friendly, match=message):
        app.create_box(tmp_path, "x", DOCUMENT, None, crew)
    assert not tmp_path.exists() or not any(tmp_path.iterdir())


@pytest.mark.parametrize("ident", ["..", "../x", "/etc", "", None, "20260101-000000-zzzzzz"])
def test_a_box_identifier_cannot_point_anywhere_else(tmp_path, ident):
    with pytest.raises(app.Friendly, match="No encuentro"):
        app.open_box(tmp_path, ident, [], "prueba")


def test_the_local_page_needs_the_token_and_its_own_host_name(tmp_path):
    server = app.Server(tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(path, body, token=server.token, host=f"127.0.0.1:{server.server_port}"):
        con = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=60)
        con.request("POST", path, json.dumps(body), {"X-QSello-Token": token, "Host": host, "Content-Type": "application/json"})
        r = con.getresponse()
        out = r.status, json.loads(r.read())
        con.close()
        return out

    try:
        assert post("/api/list", {}, token="otra")[0] == 403
        assert post("/api/list", {}, token="")[0] == 403
        assert post("/api/list", {}, host="malo.example")[0] == 403
        assert post("/api/list", {}) == (200, {"boxes": [], "damaged": []})
        crew = people()
        status, made = post("/api/create", {"name": "Web", "data": base64.b64encode(DOCUMENT).decode(), "filename": "../../n.txt", "guardians": crew})
        assert status == 200
        status, opened = post("/api/open", {"id": made["id"], "people": give(crew, 0, 2), "reason": "prueba"})
        assert status == 200 and base64.b64decode(opened["data"]) == DOCUMENT and opened["filename"] == "n.txt"
        assert post("/api/open", {"id": made["id"], "people": give(crew, 0), "reason": "prueba"})[0] == 400
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("content", [b"{", b"[]", b"\xff", b'{"name": "x"}', b'{"name": "x", "created": "y", "guardians": ["a", "b"]}', b"[" * 100_000])
def test_a_damaged_box_hides_neither_the_others_nor_itself(box, tmp_path, content):
    root, _, good = box
    shutil.copytree(root / good, tmp_path / good)
    broken = tmp_path / "20200101-000000-abcdef"
    broken.mkdir()
    (broken / "caja.json").write_bytes(content)
    found, damaged = app.scan_boxes(tmp_path)
    assert [b["id"] for b in found] == [good] and damaged == [broken.name]
    with pytest.raises((ValueError, RecursionError)):  # la página lo traduce a «la caja puede estar dañada»
        app.open_box(tmp_path, broken.name, [], "prueba")


def test_a_silent_connection_does_not_freeze_the_page(tmp_path):
    server = app.Server(tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    idle = socket.create_connection(("127.0.0.1", server.server_port))  # los navegadores abren conexiones por adelantado
    try:
        time.sleep(0.2)
        start = time.monotonic()
        assert urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=60).status == 200
        assert time.monotonic() - start < 10  # antes: los 30 s que tarda en caducar la conexión muda
    finally:
        idle.close()
        server.shutdown()
        server.server_close()


def test_the_same_phrase_written_in_two_unicode_forms_is_one_phrase(tmp_path):
    crew = people()
    crew[0]["password"], crew[1]["password"] = (unicodedata.normalize(form, "contraseña del camión") for form in ("NFC", "NFD"))
    with pytest.raises(app.Friendly, match="distintas"):
        app.create_box(tmp_path, "Familia", DOCUMENT, None, crew)
    assert not list(tmp_path.iterdir())


@pytest.fixture
def mine(box, tmp_path):
    """Una copia propia de la caja, para las pruebas que la tocan."""
    root, crew, ident = box
    shutil.copytree(root / ident, tmp_path / ident)
    (tmp_path / ident / app.CHECKS).unlink(missing_ok=True)
    return tmp_path, crew, ident


def people_of(root):
    return app.scan_boxes(root)[0][0]["people"]


def test_each_person_can_check_their_password_without_opening(mine):
    root, crew, ident = mine
    assert app.check_person(root, ident, 1, crew[1]["password"]) == "Bea"
    assert [p["checked"] for p in people_of(root)] == [False, True, False]
    assert not any(DOCUMENT in f.read_bytes() for f in (root / ident).iterdir())


@pytest.mark.parametrize("index,password", [(0, "esta no es la suya"), (0, ""), (3, "x"), (True, "x"), ("0", "x"), (0, None)])
def test_a_wrong_check_records_nothing(mine, index, password):
    root, _, ident = mine
    with pytest.raises(app.Friendly):
        app.check_person(root, ident, index, password)
    assert not (root / ident / app.CHECKS).exists()


def test_the_check_notices_a_damaged_document(mine):
    root, crew, ident = mine
    sealed = root / ident / "documento.qsel"
    data = bytearray(sealed.read_bytes())
    data[len(data) // 2] ^= 1
    sealed.write_bytes(bytes(data))
    with pytest.raises(app.Friendly, match="dañada"):
        app.check_person(root, ident, 0, crew[0]["password"])


@pytest.mark.parametrize("days,overdue", [(0, False), (180, False), (181, True), (-5, False)])
def test_the_page_warns_about_passwords_nobody_has_checked_in_six_months(mine, days, overdue):
    root, _, ident = mine
    stamp = (date.today() - timedelta(days=days)).isoformat()
    (root / ident / app.CHECKS).write_text(json.dumps({"0": stamp}), encoding="utf-8")
    first = people_of(root)[0]
    assert first["overdue"] is overdue and first["days"] == max(0, days)


@pytest.mark.parametrize("content", [b"{", b"[]", b"5", b'{"0": 7}', b'{"0": "ayer"}', b"[" * 100_000])
def test_a_damaged_check_record_hides_nothing(mine, content):
    root, _, ident = mine
    (root / ident / app.CHECKS).write_bytes(content)
    assert [p["checked"] for p in people_of(root)] == [False, False, False]


def test_opening_counts_as_checking(mine):
    root, crew, ident = mine
    app.open_box(root, ident, give(crew, 0, 2), "prueba")
    assert [p["checked"] for p in people_of(root)] == [True, False, True]


def copy_of(root, ident):
    return base64.b64decode(app.export_box(root, ident)["data"])


def test_a_copy_brings_the_box_back_on_an_empty_computer(mine, tmp_path_factory):
    root, crew, ident = mine
    blob, other = copy_of(root, ident), tmp_path_factory.mktemp("otro") / "cajas"
    restored = app.import_box(other, blob)
    out = app.open_box(other, restored, give(crew, 1, 2), "prueba")
    assert base64.b64decode(out["data"]) == DOCUMENT
    with pytest.raises(app.Friendly, match="ya está"):
        app.import_box(other, blob)


def test_a_copy_repairs_a_box_that_lost_a_key(mine):
    root, crew, ident = mine
    blob = copy_of(root, ident)
    (root / ident / "guardian-0.key").write_bytes(b"roto")
    restored = app.import_box(root, blob)
    assert restored != ident and (root / ident / "guardian-0.key").read_bytes() == b"roto"  # no se sustituye nada
    assert app.check_person(root, restored, 0, crew[0]["password"]) == "Ana"


def rezip(blob, change):
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        files = {name: z.read(name) for name in z.namelist()}
    change(files)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


@pytest.mark.parametrize("change,message", [
    (lambda f: f.pop("guardian-2.key"), "no es una copia"),
    (lambda f: f.update({"../fuera": b"x"}), "no es una copia"),
    (lambda f: f.update({"caja.json": b"{" + b" " * app.MAX_SMALL}), "demasiado grande"),
    (lambda f: f.update({"documento.qsel": b"\0" * (app.MAX_SEALED + 1)}), "demasiado grande"),
    (lambda f: f.update({"documento.qsel": f["documento.qsel"][:-1]}), "dañada"),
    (lambda f: f.update({"caja.json": b"[]"}), "dañada"),
    (lambda f: f.update({"emisor.pub": b"{}"}), "dañada"),
])
def test_a_bad_copy_is_refused_and_leaves_nothing_behind(mine, tmp_path_factory, change, message):
    root, _, ident = mine
    other = tmp_path_factory.mktemp("otro") / "cajas"
    with pytest.raises(app.Friendly, match=message):
        app.import_box(other, rezip(copy_of(root, ident), change))
    assert not other.exists() or not any(other.iterdir())


@pytest.mark.parametrize("blob", [b"", b"esto no es un zip", b"PK\x03\x04" + b"\0" * 40])
def test_something_that_is_not_a_copy_is_refused(tmp_path, blob):
    with pytest.raises(app.Friendly, match="no es una copia"):
        app.import_box(tmp_path, blob)


def test_check_copy_and_restore_work_from_the_page(tmp_path):
    server = app.Server(tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(path, body):
        con = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=60)
        con.request("POST", path, json.dumps(body), {"X-QSello-Token": server.token, "Host": f"127.0.0.1:{server.server_port}"})
        r = con.getresponse()
        out = r.status, json.loads(r.read())
        con.close()
        return out

    try:
        crew = people()
        made = post("/api/create", {"name": "Web", "data": base64.b64encode(DOCUMENT).decode(), "guardians": crew})[1]["id"]
        assert post("/api/check", {"id": made, "index": 2, "password": crew[2]["password"]}) == (200, {"name": "Carla"})
        status, copy = post("/api/export", {"id": made})
        assert status == 200 and copy["filename"].endswith(".zip")
        assert post("/api/import", {"data": copy["data"]})[0] == 400  # ya está aquí
        shutil.rmtree(tmp_path / made)
        status, back = post("/api/import", {"data": copy["data"]})
        assert status == 200
        boxes = post("/api/list", {})[1]["boxes"]
        assert [b["id"] for b in boxes] == [back["id"]] and [p["checked"] for p in boxes[0]["people"]] == [False, False, True]
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------------------------------------ rechazos que la mutación encontró sin vigilar (tools/mutar_apps.py)
@pytest.mark.parametrize("name,document,change,message", [
    ("", DOCUMENT, None, "entre 1 y 40"),
    ("x", b"", None, "vacío o pasa de 5 MB"),
    ("x", bytes(app.MAX_DOCUMENT + 1), None, "vacío o pasa de 5 MB"),
    ("x", DOCUMENT, "qwertyuiopas", "de Bea se adivinaría"),
])
def test_a_box_is_not_made_from_bad_input(tmp_path, name, document, change, message):
    crew = people()
    if change:
        crew[1]["password"] = change
    with pytest.raises(app.Friendly, match=message):
        app.create_box(tmp_path, name, document, None, crew)
    assert not list(tmp_path.iterdir())


def test_a_failure_while_saving_is_seen_and_leaves_nothing(tmp_path, monkeypatch):
    def full_disk(*_a, **_k):
        raise OSError("disco lleno")

    monkeypatch.setattr(app.envelope, "seal", full_disk)
    with pytest.raises(OSError, match="disco lleno"):
        app.create_box(tmp_path, "x", DOCUMENT, None, people())
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("who,message", [
    ([], "al menos una persona"), ("Ana", "al menos una persona"), ([{"index": 3, "password": "x"}], "Persona desconocida"),
    ([{"index": True, "password": "x"}], "Persona desconocida"), ([{"index": 0, "password": None}], "Persona desconocida"),
])
def test_opening_needs_real_people(box, who, message):
    root, _, ident = box
    with pytest.raises(app.Friendly, match=message):
        app.open_box(root, ident, who, "prueba")


def test_a_changed_opening_key_is_reported(tmp_path):
    crew = people()
    ident = app.create_box(tmp_path, "x", DOCUMENT, None, crew)
    path = tmp_path / ident
    practice = (path / "practica.frase").read_text(encoding="utf-8")
    (path / "apertura.key").unlink()
    app.keys.save_secret(path / "apertura.key", app.keys.CUSTODIO, app.envelope.SUITES[app.LEVEL].generate().seed(), practice, app.LEVEL)
    with pytest.raises(app.Friendly, match="han cambiado"):
        app.open_box(tmp_path, ident, give(crew, 0, 1), "prueba")


def test_the_page_refuses_a_body_that_is_too_big_or_not_an_object(tmp_path):
    server = app.Server(tmp_path)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(body, length=None):
        con = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        con.putrequest("POST", "/api/list", skip_host=True)
        con.putheader("Host", f"127.0.0.1:{server.server_port}")
        con.putheader("X-QSello-Token", server.token)
        con.putheader("Content-Length", str(len(body) if length is None else length))
        con.endheaders(body)
        r = con.getresponse()
        out = r.status, json.loads(r.read())["error"]
        con.close()
        return out

    try:
        assert post(b"", app.MAX_BODY + 1) == (400, "El documento pasa de 5 MB.")
        assert post(b"[]") == (400, "Petición no válida.")
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("word,why", [
    ("Maracaibo1999", "con un número"), ("gerardo2015!", "con un número"), ("1984orwellgeorge", "con un número"),
    ("teamoparasiempre", "muy usada"), ("soy rosa de caracas", "lleva tu nombre"),
])
def test_general_rules_catch_more_than_the_known_examples(word, why):
    assert why in app.weak_password(word, "Rosa")


@pytest.mark.parametrize("word", ["el gato verde duerme", "camión-lluvia-tres-patos", "K7#mPq2v!Xz9", "tres tristes tigres 1987", "la rosaleda abre tarde"])
def test_general_rules_do_not_reject_good_ones(word):
    assert app.weak_password(word, "Rosa") is None


def test_random_passwords_are_almost_never_rejected():
    rng, letters = random.Random(7), string.ascii_letters + string.digits + "-_"
    rejected = sum(app.weak_password("".join(rng.choice(letters) for _ in range(16)), "Ana") is not None for _ in range(20000))
    assert rejected <= 2  # con la regla mal ajustada eran cientos


def test_the_edges_of_the_new_password_rules():
    assert "con un número" in app.weak_password("CarlosAndres1985", "Rosa")  # justo dos mayúsculas: sigue pareciendo escrita por alguien
    assert "lleva tu nombre" in app.weak_password("soy ana de caracas", "Ana")  # un nombre de tres letras cuenta


def test_work_done_together_keeps_the_order_and_finishes_before_failing():
    done, gate = [], threading.Event()

    def slow():
        gate.wait(5)
        done.append("lento")
        return 1

    def fails(message):
        gate.set()
        raise ValueError(message)

    assert app.together(lambda: 1, lambda: 2, lambda: 3) == [1, 2, 3]
    with pytest.raises(ValueError, match="primero"):
        app.together(lambda: fails("primero"), slow, lambda: fails("segundo"))
    assert done == ["lento"]  # nadie queda escribiendo cuando ya se informó del error


def test_every_section_is_reachable_from_the_menu():
    sections = re.findall(r"<section([^>]*)>", app.PAGE)
    tasks = [re.search(r'data-tasks="(\w+)" hidden', attrs).group(1) for attrs in sections]
    assert len(sections) == 3
    assert set(re.findall(r'data-task="(\w+)"', app.PAGE)) == {*tasks, "all"}
