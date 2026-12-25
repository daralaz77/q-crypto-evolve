"""Q-Sello fácil: 2 de 3 abren, 1 no, y la página local no atiende a quien no tiene la clave de la dirección."""
import base64
import http.client
import importlib.util
import json
import secrets
import shutil
import socket
import threading
import time
import unicodedata
import urllib.request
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
