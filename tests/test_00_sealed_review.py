"""Cuatro correcciones de la revisión de Q-Sello: consentimiento antes de entregar, abrir sin sobrescribir, frases con tildes y scrypt más caro."""
import json
import os
import select
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

import pytest

from qce.core import passphrase as pf
from qce.core.errors import AuthenticationFailure, PolicyViolation
from qce.key_management import vault
from qce.key_management.keystore import KeyStore, Purpose
from qce.sealed import cli, envelope, keys

PHRASE = "frase-larga-de-prueba-123"
ACCENTS = "contraseña del camión"
NFC, NFD = (unicodedata.normalize(form, ACCENTS) for form in ("NFC", "NFD"))
SP = ["--sender-pub", "ana.pub"]


@pytest.fixture(scope="module")
def ceremony(tmp_path_factory):
    """Archivo sellado con candado, solicitud y prueba listas: falta que alguien entregue."""
    d = tmp_path_factory.mktemp("ceremonia")
    with pytest.MonkeyPatch.context() as mp:
        mp.chdir(d)
        mp.setattr(keys, "save_secret", _cheap(keys.save_secret))
        (d / "frase").write_text(PHRASE)
        (d / "frase").chmod(0o600)

        def run(*argv):
            assert cli.main([*argv, "--passphrase-file", "frase"]) == 0, argv
        for kind, name in (("emisor", "ana"), ("emisor", "gil"), ("custodio", "bea"), ("custodio", "apertura"), ("candado", "plazo")):
            run("keygen", kind, name)
        (d / "doc.txt").write_text("acta")
        lk = ["--lock", "plazo.candado", "--journal", "g.diario"]
        run("seal", "doc.txt", "d.qsel", "--sender", "ana.key", "--opener", "gil.pub", "--group", "dir:1:bea.pub", "--lock", "plazo.candado")
        run("guardian", "register", "d.qsel", *SP, *lk)
        run("guardian", "enroll", *lk, "--requester", "gil.pub", "--out", "gil.secreto")
        for name, reason in (("s.req", "motivo que se revisa"), ("otro.req", "motivo cambiado por detras")):
            run("request", "d.qsel", *SP, "--key", "gil.key", "--to", "apertura.pub", "--reason", reason, "--out", name)
        run("prove", "d.qsel", *SP, "--request", "s.req", "--secret", "gil.secreto", "--out", "s.prueba")
    return d


def _cheap(save):
    return lambda *a, **kw: save(*a, **{"n": 2**14, **kw})


@pytest.fixture
def box(ceremony, tmp_path, monkeypatch):
    """Copia limpia de la ceremonia, con una terminal de mentira: `box.answer(texto)` es lo que la persona teclea."""
    for f in ceremony.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
        (tmp_path / f.name).chmod(0o600)
    monkeypatch.chdir(tmp_path)
    tty = tmp_path / "terminal"
    monkeypatch.setattr(cli, "TERMINAL", str(tty))

    class Box:
        path, terminal = tmp_path, tty

        def answer(self, text):
            tty.write_text(text + "\n" if text else "", encoding="utf-8")
    return Box()


CONTRIBUTE = ["contribute", "d.qsel", *SP, "--key", "bea.key", "--request", "s.req", "--out", "bea.part"]
RELEASE = ["guardian", "release", "d.qsel", *SP, "--lock", "plazo.candado", "--journal", "g.diario", "--request", "s.req", "--proof", "s.prueba", "--out", "d.ficha"]


def _no_phrase(monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: pytest.fail("pidió una frase antes de que la persona dijera que sí"))


@pytest.mark.parametrize("answer", ["no", "", "s", "si, claro", "yes"])
@pytest.mark.parametrize("argv,made", [(CONTRIBUTE, "bea.part"), (RELEASE, "d.ficha")])
def test_without_a_yes_nothing_is_delivered_and_no_phrase_is_asked(box, monkeypatch, capsys, argv, made, answer):
    _no_phrase(monkeypatch)
    journal = box.path / "g.diario"
    before = journal.read_bytes()
    box.answer(answer)
    assert cli.main(argv) == 1
    assert "cancelado" in capsys.readouterr().err and not (box.path / made).exists() and not (box.path / "bea.diario").exists()
    assert journal.read_bytes() == before


@pytest.mark.parametrize("answer", ["si", " SÍ ", unicodedata.normalize("NFD", "sí")])
@pytest.mark.parametrize("argv,made", [(CONTRIBUTE, "bea.part"), (RELEASE, "d.ficha")])
def test_after_reading_the_reason_a_yes_delivers(box, argv, made, answer):
    box.answer(answer)
    assert cli.main([*argv, "--passphrase-file", "frase"]) == 0
    assert (box.path / made).exists()
    assert "motivo que se revisa" in box.terminal.read_text(encoding="utf-8")  # el motivo se enseña en la terminal, junto a la pregunta


@pytest.mark.parametrize("argv,made", [(CONTRIBUTE, "bea.part"), (RELEASE, "d.ficha")])
def test_without_a_terminal_it_refuses_unless_the_script_says_yes(box, monkeypatch, capsys, argv, made):
    monkeypatch.setattr(cli, "TERMINAL", str(box.path / "no-existe" / "terminal"))
    argv = [*argv, "--passphrase-file", "frase"]
    assert cli.main(argv) == 1
    assert "--yes" in capsys.readouterr().err and not (box.path / made).exists()
    assert cli.main([*argv, "--yes"]) == 0 and (box.path / made).exists()


def test_what_is_delivered_is_what_was_shown_even_if_the_request_file_changes(box, monkeypatch):
    def swap_then_accept(question):
        (box.path / "s.req").write_bytes((box.path / "otro.req").read_bytes())
        return "si\n"
    monkeypatch.setattr(cli, "_ask_on_terminal", swap_then_accept)
    assert cli.main([*CONTRIBUTE, "--passphrase-file", "frase"]) == 0
    seed = keys.load_secret("bea.key", keys.CUSTODIO, PHRASE)[1]
    from qce.sealed import keeper
    served = keeper.Custodian(envelope.SUITES["standard"].from_seed(seed), "bea.diario").served()
    assert [s["reason"] for s in served] == ["motivo que se revisa"]


def test_a_request_can_be_read_without_delivering_or_unlocking_anything(box, monkeypatch, capsys):
    _no_phrase(monkeypatch)
    before = sorted(p.name for p in box.path.iterdir())
    assert cli.main(["show-request", "d.qsel", *SP, "--request", "s.req"]) == 0
    assert "motivo que se revisa" in capsys.readouterr().out and sorted(p.name for p in box.path.iterdir()) == before


@pytest.mark.parametrize("target", ["d.qsel", "bea.key", "doc.txt"])
def test_opening_never_overwrites_an_existing_file(box, capsys, target):
    box.answer("si")
    for argv in (CONTRIBUTE, RELEASE):
        assert cli.main([*argv, "--passphrase-file", "frase"]) == 0
    before = (box.path / target).read_bytes()
    opening = ["open", "d.qsel", target, *SP, "--key", "apertura.key", "bea.part", "--token", "d.ficha", "--passphrase-file", "frase"]
    assert cli.main(opening) == 1
    assert "ya existe" in capsys.readouterr().err and (box.path / target).read_bytes() == before
    opening[2] = "nuevo.txt"
    assert cli.main(opening) == 0 and (box.path / "nuevo.txt").read_text() == "acta"


def test_opening_refuses_a_dangling_link_as_destination(box):
    (box.path / "enlace").symlink_to(box.path / "no-existe")
    with pytest.raises(PolicyViolation, match="ya existe"):
        envelope.open_sealed("d.qsel", "enlace", b"", None, [])
    assert (box.path / "enlace").is_symlink()


# ------------------------------------------------------------------------------------------------ frases con tildes
def test_the_forms_of_a_phrase():
    assert NFC != NFD and pf.normalize(NFD) == NFC
    assert pf.forms(NFD) == [NFC, NFD] and pf.forms(NFC) == [NFC, NFD] and pf.forms(PHRASE) == [PHRASE]


@pytest.mark.parametrize("saved,typed", [(NFC, NFD), (NFD, NFC), (NFD, NFD)])
def test_a_key_file_opens_however_the_accents_were_typed(tmp_path, saved, typed):
    keys.save_secret(tmp_path / "k", "candado", bytes(32), saved, n=2**14)
    assert keys.load_secret(tmp_path / "k", "candado", typed)[1] == bytes(32)
    with pytest.raises(AuthenticationFailure):
        keys.load_secret(tmp_path / "k", "candado", typed + "x")


@pytest.mark.parametrize("typed", [NFD, NFC])
def test_a_key_file_written_before_normalising_still_opens(tmp_path, monkeypatch, typed):
    monkeypatch.setattr(keys, "normalize", lambda p: p)  # así se escribía antes: tal cual se tecleó
    keys.save_secret(tmp_path / "vieja", "candado", bytes(32), NFD, n=2**14)
    monkeypatch.undo()
    assert keys.load_secret(tmp_path / "vieja", "candado", typed)[1] == bytes(32)


def test_the_minimum_length_counts_letters_not_accent_marks(tmp_path):
    short = unicodedata.normalize("NFD", "ó" * 11)
    assert len(short) == 22
    with pytest.raises(PolicyViolation, match="al menos 12"):
        keys.save_secret(tmp_path / "k", "candado", bytes(32), short)
    assert not (tmp_path / "k").exists()


@pytest.mark.parametrize("saved,typed", [(NFC, NFD), (NFD, NFC)])
def test_the_vault_opens_however_the_accents_were_typed(tmp_path, saved, typed):
    store = KeyStore()
    store.create(Purpose.ENCRYPT, 3600)
    vault.save(store, tmp_path / "v", saved, n=2**14)
    assert vault.load(tmp_path / "v", typed).all_ids() == store.all_ids()
    with pytest.raises(AuthenticationFailure):
        vault.load(tmp_path / "v", typed + "x")


# ------------------------------------------------------------------------------------------------ coste de scrypt
def test_new_files_use_the_recommended_scrypt_cost(tmp_path):
    keys.save_secret(tmp_path / "k", "candado", bytes(32), PHRASE)
    vault.save(KeyStore(), tmp_path / "v", PHRASE)
    assert json.loads((tmp_path / "k").read_text())["n"] == 2**17
    assert int.from_bytes((tmp_path / "v").read_bytes()[13:17], "big") == 2**17


def test_files_written_with_the_old_cost_still_open(tmp_path):
    keys.save_secret(tmp_path / "k", "candado", bytes(32), PHRASE, n=2**15)
    vault.save(KeyStore(), tmp_path / "v", PHRASE, n=2**15)
    assert keys.load_secret(tmp_path / "k", "candado", PHRASE)[1] == bytes(32) and vault.load(tmp_path / "v", PHRASE).all_ids() == []


@pytest.mark.parametrize("typed,code", [("si", 0), ("no", 1)])
def test_on_a_real_terminal_the_question_is_shown_and_the_answer_is_read_there(box, typed, code):
    """Proceso en sesión nueva con una pseudoterminal propia: la entrada estándar está cerrada, así que el «sí» solo puede venir de la terminal."""
    main_end, tty_end = os.openpty()
    child_code = (f"import sys, fcntl, termios; fcntl.ioctl({tty_end}, termios.TIOCSCTTY, 0); from qce.sealed import cli; "
                  f"sys.exit(cli.main({[*CONTRIBUTE, '--passphrase-file', 'frase']!r}))")
    root = Path(__file__).resolve().parents[1]
    shown, answered = bytearray(), False
    try:
        child = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                 cwd=box.path, env={**os.environ, "PYTHONPATH": str(root)}, start_new_session=True, pass_fds=(tty_end,))
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if select.select([main_end], [], [], 0.05)[0]:  # hay que ir leyendo: en macOS cerrar una terminal con texto sin leer bloquea
                shown += os.read(main_end, 4096)
                if not answered and b"Escribe" in shown:
                    os.write(main_end, f"{typed}\n".encode())
                    answered = True
            elif child.poll() is not None:
                break
        if child.poll() is None:
            child.kill()
        child.wait(timeout=30)
    finally:
        os.close(tty_end)
        os.close(main_end)
    assert answered and child.returncode == code and (box.path / "bea.part").exists() == (code == 0)
    assert "motivo que se revisa" in shown.decode("utf-8", "replace")


# ------------------------------------------------------------------------------------------------ ningún --out ni destino pisa un archivo
OCCUPIED = [
    ["stub", "d.qsel", *SP, "--out", "doc.txt"],
    ["request", "d.qsel", *SP, "--key", "gil.key", "--to", "apertura.pub", "--reason", "x", "--out", "doc.txt"],
    [*CONTRIBUTE[:-1], "doc.txt"],
    ["prove", "d.qsel", *SP, "--request", "s.req", "--secret", "gil.secreto", "--out", "doc.txt"],
    [*RELEASE[:-1], "doc.txt"],
    ["seal", "d.qsel", "doc.txt", "--sender", "ana.key", "--opener", "gil.pub", "--group", "dir:1:bea.pub"],
    ["reseal", "d.qsel", "doc.txt", *SP, "parte", "--key", "apertura.key", "--new-sender", "ana.key", "--opener", "gil.pub", "--group", "dir:1:bea.pub"],
]


@pytest.mark.parametrize("argv", OCCUPIED, ids=[a[0] if a[0] != "guardian" else "release" for a in OCCUPIED])
def test_no_command_overwrites_an_existing_file_and_it_refuses_before_doing_anything(box, monkeypatch, capsys, argv):
    box.answer("si")
    _no_phrase(monkeypatch)  # negarse DESPUÉS de anotar la entrega en el diario perdería lo entregado
    before = {p.name: p.read_bytes() for p in box.path.iterdir()}
    assert cli.main([*argv, "--passphrase-file", "frase"]) == 1
    assert "doc.txt ya existe" in capsys.readouterr().err
    assert {p.name: p.read_bytes() for p in box.path.iterdir()} == before


def test_a_refused_contribution_can_be_repeated_under_a_free_name(box, capsys):
    box.answer("si")
    assert cli.main([*CONTRIBUTE[:-1], "bea.key", "--passphrase-file", "frase"]) == 1
    assert cli.main([*CONTRIBUTE, "--passphrase-file", "frase"]) == 0 and (box.path / "bea.part").is_file()


def test_an_output_that_is_a_dangling_link_is_refused_too(box, capsys):
    (box.path / "enlace").symlink_to(box.path / "no-existe")
    assert cli.main(["stub", "d.qsel", *SP, "--out", "enlace"]) == 1
    assert "enlace ya existe" in capsys.readouterr().err and (box.path / "enlace").is_symlink()
