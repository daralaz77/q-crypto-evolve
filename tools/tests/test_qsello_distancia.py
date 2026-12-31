"""Q-Sello a distancia: tres carpetas (tres ordenadores) que solo se pasan archivos. Dos abren, una no, y nadie puede colar otra clave sin que cambie un código."""
import base64
import http.client
import importlib.util
import io
import json
import re
import secrets
import shutil
import threading
import zipfile
from datetime import date, timedelta
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("qsello_distancia", Path(__file__).resolve().parents[2] / "examples" / "qsello_distancia.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

DOCUMENT = "La llave está en el cajón. ñ".encode()
NAMES = ("Ana", "Bea", "Carla")


def data(download: dict) -> bytes:
    return base64.b64decode(download["data"])


def codes(cards):
    """Lo que cada persona leería por teléfono."""
    return [app.card_code(app.read_card(c)) for c in cards]


def code_of(root, box):
    return app.box_code(app._open_box_files(root, box)[3])


@pytest.fixture(scope="module")
def people(tmp_path_factory):
    """(carpetas, contraseñas, tarjetas) de tres ordenadores distintos."""
    roots = [tmp_path_factory.mktemp(n) for n in NAMES]
    words = [secrets.token_urlsafe(12) for _ in NAMES]
    for root, name, word in zip(roots, NAMES, words, strict=True):
        app.create_identity(root, name, word)
    return roots, words, [data(app.export_card(r)) for r in roots]


@pytest.fixture
def world(people, tmp_path):
    """Ana guarda el documento; las tres reciben la caja."""
    originals, words, cards = people
    roots = [Path(shutil.copytree(r, tmp_path / n)) for r, n in zip(originals, NAMES, strict=True)]
    box = app.create_box(roots[0], "Familia", DOCUMENT, None, cards, codes(cards))
    sent = data(app.export_box(roots[0], box))
    for root in roots[1:]:
        assert app.import_box(root, sent, code_of(roots[0], box)) == box
    return roots, words, cards, box, sent


def ask(world, who=0, reason="Falleció el abuelo"):
    roots, words, _, box, _ = world
    return data(app.ask_to_open(roots[who], box, reason, words[who]))


def permit(world, request, who):
    roots, words, *_ = world
    return data(app.give_permission(roots[who], request, words[who]))


@pytest.mark.parametrize("asker,helper", [(0, 1), (1, 2), (2, 0)])
def test_any_one_asks_and_any_other_helps(world, asker, helper):
    roots, words, _, box, _ = world
    request = ask(world, asker)
    seen = app.show_request(roots[helper], request)
    assert seen["who"] == NAMES[asker] and seen["reason"] == "Falleció el abuelo"
    out = app.open_with(roots[asker], box, [permit(world, request, helper)], words[asker])
    assert data(out) == DOCUMENT


def test_nobody_opens_alone(world):
    roots, words, _, box, _ = world
    request = ask(world, 0)
    with pytest.raises(app.Friendly, match="Añade el permiso"):
        app.open_with(roots[0], box, [], words[0])
    with pytest.raises(app.Friendly, match="propia petición"):
        app.give_permission(roots[0], request, words[0])
    mine = (roots[0] / "cajas" / box / "mia.part").read_bytes()
    with pytest.raises(app.Friendly, match="Todavía no se abre"):
        app.open_with(roots[0], box, [mine, mine], words[0])
    assert (roots[0] / "cajas" / box / "apertura.key").is_file()  # un intento fallido no pierde la petición


def test_no_password_or_clear_text_ever_leaves_or_stays(world):
    roots, words, cards, box, sent = world
    request = ask(world, 0)
    part = permit(world, request, 1)
    travelled = b"".join([*cards, sent, request, part])
    stored = b"".join(p.read_bytes() for root in roots for p in root.rglob("*") if p.is_file())
    for secret in [DOCUMENT, *(w.encode() for w in words)]:
        assert secret not in travelled and secret not in stored
    assert all(p.stat().st_mode & 0o077 == 0 for root in roots for p in root.rglob("*") if p.is_file() and p.suffix != ".pub")


def test_a_permission_works_once_and_only_for_the_latest_request(world):
    roots, words, _, box, _ = world
    old = permit(world, ask(world, 0), 1)
    new = ask(world, 0)
    with pytest.raises(app.Friendly, match="más reciente"):
        app.open_with(roots[0], box, [old], words[0])
    part = permit(world, new, 1)
    app.open_with(roots[0], box, [part], words[0])
    assert not any((roots[0] / "cajas" / box / n).exists() for n in app.PENDING)
    with pytest.raises(app.Friendly, match="Primero pide abrir"):
        app.open_with(roots[0], box, [part], words[0])


def test_wrong_passwords_give_nothing(world):
    roots, words, _, box, _ = world
    wrong = secrets.token_urlsafe(12)
    with pytest.raises(app.Friendly, match="no es correcta"):
        app.ask_to_open(roots[0], box, "x", wrong)
    request = ask(world, 0)
    for attempt in (lambda: app.give_permission(roots[1], request, wrong), lambda: app.open_with(roots[0], box, [b"{}"], wrong),
                    lambda: app.unlock_me(roots[0], None)):
        with pytest.raises(app.Friendly, match="contraseña"):
            attempt()


def test_an_expired_request_is_refused(world, monkeypatch):
    roots, words, *_ = world
    request = ask(world, 0)
    later = app.time.time() + app.REQUEST_LIFE + 1
    monkeypatch.setattr(app.envelope.time, "time", lambda: later)
    for attempt in (lambda: app.show_request(roots[1], request), lambda: app.give_permission(roots[1], request, words[1])):
        with pytest.raises(app.Friendly, match="CADUCADO"):
            attempt()


def test_an_outsider_cannot_ask(world, tmp_path):
    roots, words, cards, box, sent = world
    stranger, word = tmp_path / "otro", secrets.token_urlsafe(12)
    app.create_identity(stranger, "Ana", word)  # se llama igual, pero sus claves son otras
    app.import_box(stranger, sent, code_of(roots[0], box))
    with pytest.raises(app.Friendly, match="no está en esta caja"):
        app.ask_to_open(stranger, box, "x", word)
    with pytest.raises(app.Friendly, match="no está en esta caja"):
        app.give_permission(stranger, ask(world, 1), word)
    with pytest.raises(app.Friendly, match="No tienes la caja"):
        app.show_request(tmp_path / "vacio", ask(world, 1))


def test_the_codes_change_if_a_name_or_a_key_is_swapped(people):
    cards = [app.read_card(c) for c in people[2]]
    real = app.card_code(cards[0])
    assert real != app.card_code(cards[0] | {"nombre": "Bea"})
    assert real != app.card_code(cards[0] | {"custodia": cards[1]["custodia"]})
    assert real != app.card_code(cards[0] | {"firma": cards[1]["firma"]})


@pytest.mark.parametrize("change", [
    {"tipo": "otra"}, {"v": 2}, {"extra": 1}, {"nombre": ""}, {"nombre": "a\nb"}, {"nombre": "x" * 41}, {"custodia": "zz"}, {"firma": None},
])
def test_a_card_with_the_wrong_shape_is_refused(people, change):
    card = json.loads(people[2][0]) | change
    with pytest.raises(app.Friendly, match="no es una tarjeta"):
        app.read_card(json.dumps(card).encode())


@pytest.mark.parametrize("blob", [b"", b"{", b"[]", b"\xff", b"[" * 100_000])
def test_garbage_is_not_a_card_or_a_request(tmp_path, blob):
    with pytest.raises(app.Friendly):
        app.read_card(blob)
    with pytest.raises(app.Friendly):
        app.show_request(tmp_path, blob)


def test_the_same_card_twice_is_refused(people, tmp_path):
    cards = people[2]
    twin = json.dumps(json.loads(cards[0]) | {"nombre": "Otra"}).encode()
    for bad, message in (([cards[0], twin, cards[2]], "misma persona"), ([cards[0], cards[0], cards[2]], "nombre distinto"), (cards[:2], "3 personas")):
        with pytest.raises(app.Friendly, match=message):
            app.create_box(tmp_path, "x", DOCUMENT, None, bad, ["", "", ""])
    assert not (tmp_path / "cajas").exists()


def rezip(blob, change):
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        files = {name: z.read(name) for name in z.namelist()}
    change(files)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return out.getvalue()


def relabel(files):
    meta = json.loads(files["caja.json"])
    meta["personas"][0]["custodia"] = meta["personas"][1]["custodia"]
    files["caja.json"] = json.dumps(meta).encode()


@pytest.mark.parametrize("change", [
    relabel,
    lambda f: f.update({"documento.qsel": f["documento.qsel"][:-1]}),
    lambda f: f.update({"caja.json": b"[]"}),
    lambda f: f.update({"emisor.pub": b"{}"}),
    lambda f: f.update({"mia.part": b"x"}),
    lambda f: f.pop("emisor.pub"),
])
def test_a_tampered_box_is_not_added(world, tmp_path, change):
    sent = world[4]
    other = tmp_path / "nuevo"
    with pytest.raises(app.Friendly):
        app.import_box(other, rezip(sent, change), code_of(world[0][0], world[3]))
    assert not (other / "cajas").exists() or not any((other / "cajas").iterdir())


def test_a_box_that_lets_one_person_open_is_refused(people, tmp_path):
    """Una caja firmada a mano con umbral 1 no puede hacerse pasar por 2 de 3."""
    cards = [app.read_card(c) for c in people[2]]
    sender = app.HybridSigPrivateKey.generate(app.LEVELS[app.LEVEL])
    app.keys.save_public(tmp_path / "emisor.pub", app.keys.EMISOR, app.LEVEL, sender.public_bytes)
    source = io.BytesIO(DOCUMENT)
    source.size = len(DOCUMENT)
    app.envelope.seal(source, tmp_path / "documento.qsel", sender,
                      [app.envelope.Group("guardianes", 1, tuple(bytes.fromhex(c["custodia"]) for c in cards))], [bytes.fromhex(c["firma"]) for c in cards])
    meta = {"nombre": "x", "creada": "y", "archivo": None, "personas": [{k: c[k] for k in ("nombre", "custodia", "firma")} for c in cards]}
    (tmp_path / "caja.json").write_text(json.dumps(meta), encoding="utf-8")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as z:
        for name in app.BOX_FILES:
            z.writestr(name, (tmp_path / name).read_bytes())
    with pytest.raises(app.Friendly, match="no es de fiar"):
        app.import_box(tmp_path / "victima", blob.getvalue(), "0")


def test_a_damaged_box_is_shown_and_repaired_by_adding_it_again(world):
    roots, _, _, box, sent = world
    with pytest.raises(app.Friendly, match="ya está"):
        app.import_box(roots[1], sent, code_of(roots[0], box))
    (roots[1] / "cajas" / box / "documento.qsel").write_bytes(b"roto")
    assert app.list_boxes(roots[1]) == ([], [box])
    assert app.import_box(roots[1], sent, code_of(roots[0], box)) == box
    assert [b["id"] for b in app.list_boxes(roots[1])[0]] == [box]


def test_the_whole_round_through_the_two_web_pages(tmp_path):
    servers = [app.base.Server(tmp_path / n, 0, app.Handler) for n in NAMES]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def post(who, path, body=None):
        server = servers[who]
        con = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=60)
        con.request("POST", path, json.dumps(body or {}), {"X-QSello-Token": server.token, "Host": f"127.0.0.1:{server.server_port}"})
        r = con.getresponse()
        out = r.status, json.loads(r.read())
        con.close()
        return out

    def ok(who, path, body=None):
        status, out = post(who, path, body)
        assert status == 200, out
        return out

    try:
        words = [secrets.token_urlsafe(12) for _ in NAMES]
        assert ok(0, "/api/me") == {"card": None}
        for i, name in enumerate(NAMES):
            ok(i, "/api/identity", {"name": name, "password": words[i]})
        cards = [ok(i, "/api/card")["data"] for i in range(3)]
        assert ok(0, "/api/readcard", {"data": cards[1]}) == {"name": "Bea", "mine": False, "sealed": False}  # el código ajeno no se enseña
        assert ok(0, "/api/readcard", {"data": cards[0]}) == {"name": "Ana", "mine": True, "sealed": False}
        read_aloud = [ok(i, "/api/me")["card"]["code"] for i in range(3)]
        made = ok(0, "/api/create", {"name": "Web", "data": base64.b64encode(DOCUMENT).decode(), "cards": cards, "codes": ["", *read_aloud[1:]]})
        assert ok(0, "/api/export", {"id": made["id"]})["filename"] == made["file"]["filename"]
        for i in (1, 2):
            ok(i, "/api/import", {"data": made["file"]["data"], "code": made["code"].lower()})
            assert ok(i, "/api/list")["boxes"][0]["code"] == made["code"]
        request = ok(1, "/api/request", {"id": made["id"], "reason": "prueba", "password": words[1]})["data"]
        assert ok(2, "/api/preview", {"data": request})["who"] == "Bea"
        part = ok(2, "/api/permit", {"data": request, "password": words[2]})["data"]
        opened = ok(1, "/api/open", {"id": made["id"], "permits": [part], "password": words[1]})
        assert data(opened) == DOCUMENT
        assert post(1, "/api/open", {"id": made["id"], "permits": "no", "password": words[1]})[0] == 400
        assert post(1, "/api/nada")[0] == 404
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


@pytest.mark.parametrize("page", [app.PAGE, app.base.PAGE], ids=["distancia", "facil"])
def test_no_page_uses_inline_styles_that_the_browser_would_block(page):
    """La política de contenido solo admite la hoja con nonce: un style="..." se ignora en silencio."""
    assert " style=" not in page and page.count("<style") == 1


# ------------------------------------------------------------------------------------------------ que no se pierda
def test_my_keys_come_back_on_a_new_computer(world, tmp_path):
    roots, words, _, box, sent = world
    copy = data(app.export_identity(roots[1], words[1]))
    assert words[1].encode() not in copy
    new = tmp_path / "portatil-nuevo"
    assert app.import_identity(new, copy, words[1])["nombre"] == "Bea"
    app.import_box(new, sent, code_of(roots[0], box))
    part = data(app.give_permission(new, ask(world, 0), words[1]))  # el ordenador nuevo sirve de verdad
    assert data(app.open_with(roots[0], box, [part], words[0])) == DOCUMENT
    with pytest.raises(app.Friendly, match="no se sustituye"):
        app.import_identity(new, copy, words[1])


def test_keys_are_not_handed_out_or_taken_without_the_password(world, tmp_path):
    roots, words, *_ = world
    with pytest.raises(app.Friendly, match="contraseña"):
        app.export_identity(roots[1], words[0])
    copy = data(app.export_identity(roots[1], words[1]))
    with pytest.raises(app.Friendly, match="contraseña"):
        app.import_identity(tmp_path / "n", copy, words[0])
    assert not (tmp_path / "n" / "yo").exists() and not list((tmp_path / "n").iterdir())


def test_a_copy_whose_card_names_other_keys_is_refused(world, people, tmp_path):
    roots, words, *_ = world
    other = people[2][0]  # la tarjeta de Ana dentro de las llaves de Bea
    forged = rezip(data(app.export_identity(roots[1], words[1])), lambda f: f.update({"tarjeta.json": other}))
    with pytest.raises(app.Friendly, match="no corresponde"):
        app.import_identity(tmp_path / "n", forged, words[1])
    assert not (tmp_path / "n" / "yo").exists()


def standing(root, box):
    return {p["name"]: p for b in app.list_boxes(root)[0] if b["id"] == box for p in b["people"]}


def test_a_notice_tells_the_others_who_still_has_access(world):
    roots, words, _, box, _ = world
    assert not standing(roots[0], box)["Bea"]["checked"]
    notice = data(app.still_here(roots[1], box, words[1]))
    assert app.note_alive(roots[0], [notice]) == ["Bea"]
    assert standing(roots[0], box)["Bea"] | {"code": ""} == {"name": "Bea", "code": "", "days": 0, "checked": True, "overdue": False}
    assert DOCUMENT not in notice and words[1].encode() not in notice


@pytest.mark.parametrize("change", [
    {"fecha": "2020-01-01"}, {"fecha": "nunca"}, {"firma": "00"}, {"firma": "zz"}, {"quien": "0" * 64}, {"caja": "0" * 64}, {"tipo": "otro"}, {"v": 2}, {"x": 1},
])
def test_an_altered_notice_records_nothing(world, change):
    roots, words, _, box, _ = world
    good = data(app.still_here(roots[1], box, words[1]))
    bad = json.dumps(json.loads(good) | change).encode()
    for batch in ([bad], [good, bad]):  # uno malo no deja anotar tampoco los buenos
        with pytest.raises(app.Friendly):
            app.note_alive(roots[0], batch)
    assert not (roots[0] / "cajas" / box / app.SEEN).exists()


def test_nobody_can_speak_for_another_and_old_notices_do_not_go_back(world, monkeypatch):
    roots, words, _, box, _ = world
    as_bea = json.loads(data(app.still_here(roots[2], box, words[2])))
    as_bea["quien"] = json.loads(data(app.still_here(roots[1], box, words[1])))["quien"]
    with pytest.raises(app.Friendly, match="no es un aviso"):
        app.note_alive(roots[0], [json.dumps(as_bea).encode()])

    class Then(date):
        @classmethod
        def today(cls):
            return date.today() - timedelta(days=400)

    monkeypatch.setattr(app, "date", Then)
    old = data(app.still_here(roots[1], box, words[1]))
    monkeypatch.setattr(app, "date", date)
    app.note_alive(roots[2], [old])
    assert standing(roots[2], box)["Bea"]["overdue"]
    app.note_alive(roots[2], [data(app.still_here(roots[1], box, words[1]))])
    app.note_alive(roots[2], [old])
    assert standing(roots[2], box)["Bea"]["days"] == 0


@pytest.mark.parametrize("blob", [b"", b"[]", b"{", b"[" * 100_000])
def test_garbage_is_not_a_notice(tmp_path, blob):
    with pytest.raises(app.Friendly):
        app.note_alive(tmp_path, [blob])


def test_changing_a_person_needs_the_quorum_and_gives_a_new_box(world, tmp_path):
    roots, words, cards, box, _ = world
    dora, word = tmp_path / "dora", secrets.token_urlsafe(12)
    app.create_identity(dora, "Dora", word)
    now = [cards[0], cards[1], data(app.export_card(dora))]  # Carla sale, entra Dora

    with pytest.raises(app.Friendly, match="Primero pide abrir"):
        app.reseal_for(roots[0], box, [b"{}"], words[0], now, codes(now))
    request = ask(world, 0)
    mine = (roots[0] / "cajas" / box / "mia.part").read_bytes()
    with pytest.raises(app.Friendly, match="Todavía no se abre"):
        app.reseal_for(roots[0], box, [mine], words[0], now, codes(now))
    assert sorted(p.name for p in (roots[0] / "cajas").iterdir()) == [box]  # un intento fallido no deja nada

    new = app.reseal_for(roots[0], box, [permit(world, request, 1)], words[0], now, codes(now))
    assert new != box
    stored = b"".join(p.read_bytes() for p in roots[0].rglob("*") if p.is_file())
    assert DOCUMENT not in stored
    flags = {b["id"]: b["replaced"] for b in app.list_boxes(roots[0])[0]}
    assert flags == {box: "Ana", new: None}

    app.import_box(dora, data(app.export_box(roots[0], new)), code_of(roots[0], new))
    request = data(app.ask_to_open(dora, new, "soy la nueva", word))
    part = data(app.give_permission(roots[0], request, words[0]))
    assert data(app.open_with(dora, new, [part], word)) == DOCUMENT
    with pytest.raises(app.Friendly, match="No tienes la caja"):
        app.show_request(roots[2], request)  # Carla no la tiene...
    app.import_box(roots[2], data(app.export_box(roots[0], new)), code_of(roots[0], new))
    with pytest.raises(app.Friendly, match="no está en esta caja"):
        app.give_permission(roots[2], request, words[2])  # ...y aunque la consiga, no sirve para ella


def test_the_new_actions_work_from_the_page(world, tmp_path):
    roots, words, cards, box, _ = world
    servers = [app.base.Server(r, 0, app.Handler) for r in (roots[0], roots[1], tmp_path / "nuevo")]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def ok(who, path, body):
        server = servers[who]
        con = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=60)
        con.request("POST", path, json.dumps(body), {"X-QSello-Token": server.token, "Host": f"127.0.0.1:{server.server_port}"})
        r = con.getresponse()
        status, out = r.status, json.loads(r.read())
        con.close()
        assert status == 200, out
        return out

    try:
        notice = ok(1, "/api/alive", {"id": box, "password": words[1]})["data"]
        assert ok(0, "/api/seen", {"notices": [notice]}) == {"names": ["Bea"]}
        copy = ok(1, "/api/backup", {"password": words[1]})["data"]
        assert ok(2, "/api/restore", {"data": copy, "password": words[1]}) == {}
        request = ok(0, "/api/request", {"id": box, "reason": "cambio", "password": words[0]})["data"]
        part = ok(1, "/api/permit", {"data": request, "password": words[1]})["data"]
        made = ok(0, "/api/reseal", {"id": box, "permits": [part], "password": words[0], "cards": [base64.b64encode(c).decode() for c in cards],
                                     "codes": codes(cards)})
        assert made["id"] != box and made["file"]["filename"].endswith(".qsello-caja")
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def test_a_box_is_only_removed_when_asked_and_confirmed(world, tmp_path):
    roots, _, _, box, sent = world
    outside = tmp_path / "no-tocar"
    outside.mkdir()
    for bad, sure in ((box, False), (box, "true"), ("..", True), (str(outside), True), (None, True)):
        with pytest.raises(app.Friendly):
            app.remove_box(roots[1], bad, sure)
    assert outside.is_dir() and [b["id"] for b in app.list_boxes(roots[1])[0]] == [box]
    app.remove_box(roots[1], box, True)
    assert app.list_boxes(roots[1])[0] == [] and (roots[1] / "yo").is_dir()
    assert [b["id"] for b in app.list_boxes(roots[0])[0]] == [box]  # la de Ana sigue
    app.import_box(roots[1], sent, code_of(roots[0], box))
    assert [b["id"] for b in app.list_boxes(roots[1])[0]] == [box]


# ------------------------------------------------------------------------------------------------ suplantación, contraseñas, cortes y caja antigua
def test_a_swapped_card_is_refused_because_the_code_read_aloud_does_not_match(world, people, tmp_path):
    roots, _, cards, box, _ = world
    app.create_identity(tmp_path / "intruso", "Bea", secrets.token_urlsafe(12))
    swapped = [cards[0], data(app.export_card(tmp_path / "intruso")), cards[2]]
    with pytest.raises(app.Friendly, match="de Bea no coincide"):
        app.create_box(roots[0], "Trampa", DOCUMENT, None, swapped, codes(cards))  # Bea lee SU código
    for missing in (None, [], ["", "", ""]):
        with pytest.raises(app.Friendly, match="código"):
            app.create_box(roots[0], "Trampa", DOCUMENT, None, cards, missing)
    assert [p.name for p in (roots[0] / "cajas").iterdir()] == [box]


def test_the_code_may_be_typed_loosely_but_not_wrongly():
    real = "0A1B-2C3D-4E5F-6071"
    for typed in (real, real.lower(), "0a1b 2c3d 4e5f 6071", "oAlB2C3D4E5F6O7I"):
        assert app._same_code(typed, real)
    for typed in ("", "0A1B-2C3D-4E5F-6072", "0A1B", real + "0", None, 7):
        assert not app._same_code(typed, real)


def test_a_box_is_not_added_without_its_code(world, tmp_path):
    sent = world[4]
    for code in (None, "", "0000-0000-0000-0000"):
        with pytest.raises(app.Friendly, match="código de la caja"):
            app.import_box(tmp_path / "nuevo", sent, code)
    assert not any((tmp_path / "nuevo" / "cajas").iterdir())


@pytest.mark.parametrize("word", ["aaaaaaaaaaaa", "123456789012", "qwertyuiopas", "abcabcabcabc", "passwordpassword", "contraseña123", " " * 12,
                                  "Carlota2026!", "iloveyou1234", "ABCDEFGHIJKL", "1qaz2wsx3edc", "hola hola hola"])
def test_guessable_passwords_are_refused(tmp_path, word):
    with pytest.raises(app.Friendly, match="adivinaría"):
        app.create_identity(tmp_path, "Carlota", word)
    assert not (tmp_path / "yo").exists()


@pytest.mark.parametrize("word", ["el gato verde duerme", "Mi abuela hacía arepas", "camión-lluvia-tres-patos", "K7#mPq2v!Xz9",
                                  "tres tristes tigres 1987", "contraseña del camión", "cuatro sillas junto al mar"])
def test_reasonable_passwords_are_accepted(word):
    assert app.base.weak_password(word, "Carlota") is None


def test_a_cut_while_asking_leaves_no_half_request(world, monkeypatch):
    roots, words, _, box, _ = world

    def cut(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(app.keys, "save_secret", cut)
    with pytest.raises(KeyboardInterrupt):
        ask(world, 0)
    assert not app.list_boxes(roots[0])[0][0]["waiting"]
    with pytest.raises(app.Friendly, match="Primero pide abrir"):
        app.open_with(roots[0], box, [b"x"], words[0])


def test_a_cut_while_removing_leaves_the_box_gone_not_broken(world, monkeypatch):
    roots, _, _, box, _ = world
    monkeypatch.setattr(app.shutil, "rmtree", lambda *_a, **_k: None)  # el corte llega antes de borrar nada
    app.remove_box(roots[1], box, True)
    assert app.list_boxes(roots[1]) == ([], [])
    monkeypatch.undo()
    app.import_box(roots[1], world[4], code_of(roots[0], box))
    app.remove_box(roots[1], box, True)
    assert not list((roots[1] / "cajas").iterdir())  # la siguiente vez también se lleva los restos


def replaced_on(root, box):
    return next(b["replaced"] for b in app.list_boxes(root)[0] if b["id"] == box)


def resealed(world, tmp_path):
    """Ana, con permiso de Bea, cambia a Carla por Dora."""
    roots, words, cards, box, _ = world
    app.create_identity(tmp_path / "dora", "Dora", secrets.token_urlsafe(12))
    now = [cards[0], cards[1], data(app.export_card(tmp_path / "dora"))]
    new = app.reseal_for(roots[0], box, [permit(world, ask(world, 0), 1)], words[0], now, codes(now))
    return new, data(app.export_box(roots[0], new))


def test_the_others_see_the_old_box_marked_but_can_still_open_it(world, tmp_path):
    roots, words, _, box, _ = world
    new, sent = resealed(world, tmp_path)
    assert replaced_on(roots[2], box) is None
    app.import_box(roots[2], sent, code_of(roots[0], new))
    assert replaced_on(roots[2], box) == "Ana" and replaced_on(roots[2], new) is None
    request = data(app.ask_to_open(roots[2], box, "no me fío del cambio", words[2]))  # una sola persona no puede inutilizarla
    assert data(app.open_with(roots[2], box, [permit(world, request, 1)], words[2])) == DOCUMENT


def forge(files, **change):
    files["sustituye.json"] = json.dumps(json.loads(files["sustituye.json"]) | change).encode()


@pytest.mark.parametrize("change", [
    {"firma": "00"}, {"firma": "zz"}, {"quien": "0" * 64}, {"antigua": "0" * 64}, {"tipo": "otro"}, {"v": 2}, {"antigua": None}, {"extra": 1},
])
def test_a_false_replacement_note_marks_nothing(world, tmp_path, change):
    roots, _, _, box, _ = world
    new, sent = resealed(world, tmp_path)
    app.import_box(roots[2], rezip(sent, lambda f: forge(f, **change)), code_of(roots[0], new))
    assert replaced_on(roots[2], box) is None


def test_a_note_cannot_be_moved_to_another_box(world, tmp_path):
    roots, _, cards, box, _ = world
    _, sent = resealed(world, tmp_path)
    note = zipfile.ZipFile(io.BytesIO(sent)).read("sustituye.json")
    other = app.create_box(roots[0], "Otra", b"otro documento", None, cards, codes(cards))
    moved = rezip(data(app.export_box(roots[0], other)), lambda f: f.update({"sustituye.json": note}))
    app.import_box(roots[2], moved, code_of(roots[0], other))
    assert replaced_on(roots[2], box) is None


# ------------------------------------------------------------------------------------------------ frase acordada: sin llamada, todo por el mismo chat
WITH_BEA = "el verano que se rompió la canoa azul"
WITH_CARLA = "la sopa fría de la tía en Mérida"


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(app, "PHRASE_N", 2**10)  # el coste real se comprueba aparte


def agreed(people):
    """Las tarjetas tal como llegan por el chat: Bea y Carla sellan la suya con su frase con Ana."""
    roots, _, cards = people
    return [cards[0], data(app.export_card(roots[1], WITH_BEA)), data(app.export_card(roots[2], WITH_CARLA))]


def test_the_cost_of_guessing_a_phrase_is_the_slow_one():
    assert app.PHRASE_N == app.keys.SCRYPT_N == 2**17


def test_a_box_is_made_and_received_with_phrases_and_no_call(world, people, quick):
    roots, *_ = world
    sealed = agreed(people)
    box = app.create_box(roots[0], "Sin llamada", DOCUMENT, None, sealed, ["", WITH_BEA.upper(), "  La sopa fria de la tia en Merida "])
    sent = data(app.export_box(roots[0], box))
    for who, phrase in ((1, WITH_BEA), (2, WITH_CARLA)):
        assert app.import_box(roots[who], sent, phrase) == box
    for secret in (WITH_BEA, WITH_CARLA):  # la frase no viaja ni se guarda, en ninguna forma
        inside = zipfile.ZipFile(io.BytesIO(sent))
        travelled = b"".join([*sealed, inside.read(app.SEALS), inside.read("caja.json")])
        assert secret.encode() not in travelled and app.base._plain(secret).encode() not in travelled


def test_someone_who_controls_the_chat_cannot_swap_a_card(world, people, tmp_path, quick):
    roots, _, cards, box, _ = world
    sealed = agreed(people)
    proofs = ["", WITH_BEA, WITH_CARLA]
    app.create_identity(tmp_path / "intruso", "Bea", secrets.token_urlsafe(12))
    forged = data(app.export_card(tmp_path / "intruso", "una frase que el intruso se inventa"))
    stripped = data(app.export_card(tmp_path / "intruso"))
    moved = json.dumps(json.loads(stripped) | {"sello": json.loads(sealed[1])["sello"]}).encode()  # el sello de la Bea de verdad
    for fake in (forged, stripped, moved):
        with pytest.raises(app.Friendly, match="de Bea no coincide"):
            app.create_box(roots[0], "Trampa", DOCUMENT, None, [sealed[0], fake, sealed[2]], proofs)
    assert [p.name for p in (roots[0] / "cajas").iterdir()] == [box]


def test_a_guardian_who_knows_their_own_phrase_cannot_pose_as_another(world, people, tmp_path, quick):
    roots = world[0]
    sealed = agreed(people)
    app.create_identity(tmp_path / "carla-falsa", "Bea", secrets.token_urlsafe(12))  # Carla fabrica una «Bea» con la frase que sí conoce
    fake = data(app.export_card(tmp_path / "carla-falsa", WITH_CARLA))
    with pytest.raises(app.Friendly, match="de Bea no coincide"):
        app.create_box(roots[0], "Trampa", DOCUMENT, None, [sealed[0], fake, sealed[2]], ["", WITH_BEA, WITH_CARLA])
    shared = [sealed[0], fake, data(app.export_card(roots[2], WITH_CARLA))]  # si la frase fuera «de todas», colaría: por eso se rechaza
    with pytest.raises(app.Friendly, match="su propia frase"):
        app.create_box(roots[0], "Trampa", DOCUMENT, None, shared, ["", WITH_CARLA, WITH_CARLA])


def test_a_box_swapped_in_the_chat_is_not_added(world, people, tmp_path, quick):
    roots, _, cards, *_ = world
    sealed = agreed(people)
    good = app.create_box(roots[0], "Buena", DOCUMENT, None, sealed, ["", WITH_BEA, WITH_CARLA])
    good_zip = data(app.export_box(roots[0], good))
    evil = app.create_box(tmp_path / "intruso", "Buena", b"documento falso", None, cards, codes(cards))
    evil_zip = data(app.export_box(tmp_path / "intruso", evil))
    old_seals = zipfile.ZipFile(io.BytesIO(good_zip)).read(app.SEALS)
    for blob in (evil_zip, rezip(evil_zip, lambda f: f.update({app.SEALS: old_seals})), rezip(good_zip, lambda f: f.pop(app.SEALS)),
                 rezip(good_zip, lambda f: f.update({app.SEALS: b"[]"}))):
        with pytest.raises(app.Friendly, match="código de la caja"):
            app.import_box(roots[1], blob, WITH_BEA)
    with pytest.raises(app.Friendly, match="código de la caja"):
        app.import_box(roots[1], good_zip, WITH_CARLA)  # la frase de otra pareja no sirve


@pytest.mark.parametrize("phrase", ["Toby", "mi perro se llama", "a b c d", "casa casa casa casa casa", "1 2 3 4 5 6 7 8 9 10 11 12"])
def test_a_guessable_agreed_phrase_is_refused(people, phrase):
    with pytest.raises(app.Friendly, match="4 palabras"):
        app.export_card(people[0][1], phrase)


@pytest.mark.parametrize("seal", [None, [], "x", {"sal": "00", "mac": "00"}, {"sal": "zz" * 16, "mac": "0" * 64}, {"sal": "0" * 32}])
def test_a_card_with_a_broken_seal_is_refused(people, seal):
    card = json.loads(people[2][0]) | {"sello": seal}
    with pytest.raises(app.Friendly, match="no es una tarjeta"):
        app.read_card(json.dumps(card).encode())


# ------------------------------------------------------------------------------------------------ rechazos que la mutación encontró sin vigilar (tools/mutar_apps.py)
def test_a_card_is_made_once_with_a_long_enough_password(tmp_path, monkeypatch):
    with pytest.raises(app.Friendly, match="al menos 12"):
        app.create_identity(tmp_path, "Ana", "corta")
    for needs_card in (lambda: app.export_card(tmp_path), lambda: app.unlock_me(tmp_path, "x")):
        with pytest.raises(app.Friendly, match="Primero crea tu tarjeta"):
            needs_card()

    def full_disk(*_a, **_k):
        raise OSError("disco lleno")

    monkeypatch.setattr(app.keys, "save_secret", full_disk)
    with pytest.raises(OSError, match="disco lleno"):  # el fallo se ve, no se traga
        app.create_identity(tmp_path, "Ana", secrets.token_urlsafe(12))
    assert not list(tmp_path.iterdir())
    monkeypatch.undo()
    app.create_identity(tmp_path, "Ana", secrets.token_urlsafe(12))
    with pytest.raises(app.Friendly, match="Ya tienes tu tarjeta"):
        app.create_identity(tmp_path, "Otra", secrets.token_urlsafe(12))


def test_damaged_and_unknown_things_are_named_as_such(world, tmp_path):
    roots, words, _, box, _ = world
    broken = rezip(data(app.export_identity(roots[1], words[1])), lambda f: f.update({"custodia.key": b"{}"}))
    with pytest.raises(app.Friendly, match="copia de tus llaves está dañada"):
        app.import_identity(tmp_path / "n", broken, words[1])
    with pytest.raises(app.Friendly, match="No encuentro esa caja"):
        app.export_box(roots[0], "0" * 16)
    (roots[0] / "cajas" / box / "documento.qsel").write_bytes(b"roto")
    with pytest.raises(app.Friendly, match="Esa caja está dañada"):
        app.export_box(roots[0], box)


def test_a_document_must_fit_and_each_person_must_be_identified(people, tmp_path):
    cards = people[2]
    for document in (b"", bytes(app.base.MAX_DOCUMENT + 1)):
        with pytest.raises(app.Friendly, match="vacío o pasa de 5 MB"):
            app.create_box(tmp_path, "x", document, None, cards, codes(cards))
    with pytest.raises(app.Friendly, match="Escribe el código que te lee Bea"):
        app.create_box(tmp_path, "x", DOCUMENT, None, cards, [codes(cards)[0], "  ", codes(cards)[2]])


def test_a_card_whose_key_is_not_a_key_is_refused(people, tmp_path):
    cards = list(people[2])
    cards[1] = json.dumps(json.loads(cards[1]) | {"custodia": "ff" * app.SUITE.pk_len}).encode()
    with pytest.raises(app.Friendly, match="tarjeta de Bea está dañada"):
        app.create_box(tmp_path, "x", DOCUMENT, None, cards, codes(cards))
    assert not (tmp_path / "cajas").exists()


def test_a_stranger_who_has_a_copy_of_the_box_cannot_ask_for_permission(world):
    roots, words, _, box, _ = world
    path = roots[0] / "cajas" / box
    env, stranger = app.envelope, app.HybridSigPrivateKey.generate(app.LEVELS[app.LEVEL])
    hd = env.verify_file(path / "documento.qsel", app.keys.load_public(path / "emisor.pub", app.keys.EMISOR))[0]
    # la biblioteca no le deja construirla: el intruso la escribe a mano y la firma bien, con SU clave
    kem, signer, nonce, now = app.SUITE.generate().public_bytes, stranger.public_bytes, secrets.token_bytes(16), int(app.time.time())
    message = env._request_message(hd.digest, kem, signer, "soy el primo", now, now + 600, nonce)
    request = json.dumps({"v": 4, "file": hd.digest.hex(), "kem": env._b64(kem), "signer": env._b64(signer), "reason": "soy el primo", "issued": now,
                          "expires": now + 600, "nonce": env._b64(nonce), "sig": env._b64(stranger.sign(message, env.CTX_REQUEST))}).encode()
    for attempt in (lambda: app.show_request(roots[1], request), lambda: app.give_permission(roots[1], request, words[1])):
        with pytest.raises(app.Friendly, match="no viene de nadie de esta caja"):
            attempt()


def test_a_key_that_is_not_the_one_in_the_box_is_reported(world):
    """La contraseña abre los archivos de este ordenador, pero la llave ya no es la de la caja."""
    roots, words, _, box, _ = world
    request = ask(world, 0)
    other = app.SUITE.generate()
    path = roots[1] / "yo" / "custodia.key"
    path.unlink()
    app.keys.save_secret(path, app.keys.CUSTODIO, other.seed(), words[1], app.LEVEL)
    with pytest.raises(app.Friendly, match="No se pudo dar el permiso"):
        app.give_permission(roots[1], request, words[1])
    with pytest.raises(app.Friendly, match="la caja está dañada"):
        app.still_here(roots[1], box, words[1])


def test_empty_or_oversized_inputs_are_refused(world, monkeypatch):
    roots, words, _, box, _ = world
    ask(world, 0)
    with pytest.raises(app.Friendly, match="Escribe tu contraseña"):
        app.open_with(roots[0], box, [b"x"], "")
    with pytest.raises(app.Friendly, match="Elige el aviso"):
        app.note_alive(roots[0], [])
    for value in ("no", None, ["eA=="] * 9):
        with pytest.raises(app.Friendly, match="Petición no válida"):
            app._unb64_list(value)

    class Ahead(date):
        @classmethod
        def today(cls):
            return date.today() + timedelta(days=10)

    monkeypatch.setattr(app, "date", Ahead)
    early = data(app.still_here(roots[1], box, words[1]))
    monkeypatch.setattr(app, "date", date)
    with pytest.raises(app.Friendly, match="fecha futura"):
        app.note_alive(roots[0], [early])


def test_every_section_belongs_to_a_task_and_every_task_has_a_button():
    """El menú oculta apartados: uno sin tarea, o una tarea sin botón, quedaría inalcanzable."""
    sections = re.findall(r"<section([^>]*)>", app.PAGE)
    tasks = [re.search(r'data-tasks="(\w+)" hidden', attrs).group(1) for attrs in sections]
    assert len(sections) == 7
    assert set(re.findall(r'data-task="(\w+)"', app.PAGE)) == {*tasks, "all"}


@pytest.mark.parametrize("named", [7, 2.5, True, None])
def test_a_request_that_names_no_box_at_all_is_explained(world, named):
    roots, *_ = world
    request = json.loads(ask(world, 2))
    request["file"] = named
    with pytest.raises(app.Friendly, match="No tienes la caja"):
        app.show_request(roots[0], json.dumps(request).encode())


def test_another_damaged_box_does_not_stop_a_request_for_a_good_one(world):
    roots, _, cards, box, _ = world
    spoiled = [app.create_box(roots[1], f"Otra {n}", b"recetas", None, cards, codes(cards)) for n in range(3)]
    for other in spoiled:
        (roots[1] / "cajas" / other / "documento.qsel").write_bytes(b"roto")
    assert app.show_request(roots[1], ask(world, 0, "Se perdió el papel"))["box"] == "Familia"


def rename_box(files):
    meta = json.loads(files["caja.json"])
    meta["nombre"], meta["archivo"] = "Fotos del verano", "abrir-esto.command"
    files["caja.json"] = json.dumps(meta).encode()


def swap_names(files):
    meta = json.loads(files["caja.json"])
    one, two = meta["personas"][1], meta["personas"][2]
    one["nombre"], two["nombre"] = two["nombre"], one["nombre"]
    files["caja.json"] = json.dumps(meta).encode()


@pytest.mark.parametrize("change", [rename_box, swap_names, lambda f: f.update({app.META_SEAL: f[app.META_SEAL][:-1]})])
def test_nobody_can_change_the_names_on_the_way_even_with_the_right_code(world, tmp_path, change):
    """El código de la caja no cubría la ficha: se podía cambiar el nombre de la caja, el del archivo y quién es quién, y el código seguía valiendo."""
    sent = world[4]
    with pytest.raises(app.Friendly, match="no es de fiar"):
        app.import_box(tmp_path / "nuevo", rezip(sent, change), code_of(world[0][0], world[3]))
    assert not any((tmp_path / "nuevo" / "cajas").iterdir())


def test_the_signature_of_the_names_cannot_simply_be_removed(world, tmp_path):
    sent = world[4]
    with pytest.raises(app.Friendly, match="falta la firma"):
        app.import_box(tmp_path / "nuevo", rezip(sent, lambda f: f.pop(app.META_SEAL)), code_of(world[0][0], world[3]))
    assert not any((tmp_path / "nuevo" / "cajas").iterdir())


def test_a_box_saved_before_the_names_were_signed_still_works_where_it_already_is(world):
    roots, words, _, box, _ = world
    for root in roots:
        (root / "cajas" / box / app.META_SEAL).unlink()
    assert [b["id"] for b in app.list_boxes(roots[0])[0]] == [box]
    request = ask(world)
    assert data(app.open_with(roots[0], box, [permit(world, request, 1)], words[0])) == DOCUMENT
    app.export_box(roots[0], box)
