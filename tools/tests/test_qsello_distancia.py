"""Q-Sello a distancia: tres carpetas (tres ordenadores) que solo se pasan archivos. Dos abren, una no, y nadie puede colar otra clave sin que cambie un código."""
import base64
import http.client
import importlib.util
import io
import json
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
    box = app.create_box(roots[0], "Familia", DOCUMENT, None, cards)
    sent = data(app.export_box(roots[0], box))
    for root in roots[1:]:
        assert app.import_box(root, sent) == box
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
    app.import_box(stranger, sent)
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
            app.create_box(tmp_path, "x", DOCUMENT, None, bad)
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
        app.import_box(other, rezip(sent, change))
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
        app.import_box(tmp_path / "victima", blob.getvalue())


def test_a_damaged_box_is_shown_and_repaired_by_adding_it_again(world):
    roots, _, _, box, sent = world
    with pytest.raises(app.Friendly, match="ya está"):
        app.import_box(roots[1], sent)
    (roots[1] / "cajas" / box / "documento.qsel").write_bytes(b"roto")
    assert app.list_boxes(roots[1]) == ([], [box])
    assert app.import_box(roots[1], sent) == box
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
        assert ok(0, "/api/readcard", {"data": cards[1]})["code"] == ok(1, "/api/me")["card"]["code"]
        made = ok(0, "/api/create", {"name": "Web", "data": base64.b64encode(DOCUMENT).decode(), "cards": cards})
        for i in (1, 2):
            ok(i, "/api/import", {"data": made["file"]["data"]})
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
    app.import_box(new, sent)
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
        app.reseal_for(roots[0], box, [b"{}"], words[0], now)
    request = ask(world, 0)
    mine = (roots[0] / "cajas" / box / "mia.part").read_bytes()
    with pytest.raises(app.Friendly, match="Todavía no se abre"):
        app.reseal_for(roots[0], box, [mine], words[0], now)
    assert sorted(p.name for p in (roots[0] / "cajas").iterdir()) == [box]  # un intento fallido no deja nada

    new = app.reseal_for(roots[0], box, [permit(world, request, 1)], words[0], now)
    assert new != box
    stored = b"".join(p.read_bytes() for p in roots[0].rglob("*") if p.is_file())
    assert DOCUMENT not in stored
    flags = {b["id"]: b["replaced"] for b in app.list_boxes(roots[0])[0]}
    assert flags == {box: True, new: False}

    app.import_box(dora, data(app.export_box(roots[0], new)))
    request = data(app.ask_to_open(dora, new, "soy la nueva", word))
    part = data(app.give_permission(roots[0], request, words[0]))
    assert data(app.open_with(dora, new, [part], word)) == DOCUMENT
    with pytest.raises(app.Friendly, match="No tienes la caja"):
        app.show_request(roots[2], request)  # Carla no la tiene...
    app.import_box(roots[2], data(app.export_box(roots[0], new)))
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
        made = ok(0, "/api/reseal", {"id": box, "permits": [part], "password": words[0], "cards": [base64.b64encode(c).decode() for c in cards]})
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
    app.import_box(roots[1], sent)
    assert [b["id"] for b in app.list_boxes(roots[1])[0]] == [box]
