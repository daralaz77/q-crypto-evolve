"""Los archivos internos dañados (registro de confianza, bitácoras, gates.json, marcador STABLE, diario de Q-Sello) dan un error propio, nunca un cierre."""
import json
from pathlib import Path

import pytest

from qce.core.chainlog import ChainLog, _digest, body_of
from qce.core.errors import IntegrityError, QCEError
from qce.evolve import ceremony, gates
from qce.learning.ledger import Ledger
from qce.sealed.journal import Journal
from qce.security import approvals

DEEP = "[" * 200_000
RID = "ab" * 8
BAD_REGISTRIES = ["{", DEEP, "[1]", '{"p": 5}', '{"p": {"public_key": "00"}}', '{"p": {"role": "approver"}}', '{"p": {"role": 1, "public_key": "00"}}']


def _registry(root: Path, text: str) -> Path:
    (root / "trust").mkdir()
    (root / "trust" / "registry.json").write_text(text, encoding="utf-8")
    return root / "trust" / "registry.json"


@pytest.mark.parametrize("text", BAD_REGISTRIES, ids=["sin-cerrar", "anidado", "lista", "entrada-no-objeto", "sin-rol", "sin-clave", "rol-no-texto"])
def test_a_damaged_trust_registry_is_a_typed_error_for_every_reader_and_is_never_rewritten(tmp_path, text):
    reg = _registry(tmp_path, text)
    before = reg.read_bytes()
    (tmp_path / "reviews").mkdir()
    for read in (lambda: approvals.valid_statements(tmp_path, RID, "approver"), lambda: approvals.has_valid_veto(tmp_path, RID, "approver"),
                 lambda: approvals.register(tmp_path, "approver", "p", b"x"), lambda: ceremony.sign(tmp_path, tmp_path / "k", "approver", "p", RID, "accept")):
        with pytest.raises(IntegrityError, match="registro de confianza"):
            read()
    assert reg.read_bytes() == before


def test_a_missing_trust_registry_is_empty(tmp_path):
    assert approvals.load_registry(tmp_path) == {}


def _chain(path: Path, body: str) -> Path:
    """Una cadena de una entrada con huellas CORRECTAS y el cuerpo que se quiera: la integridad no dice nada sobre la forma."""
    entry = {"i": 0, "ts": 1.0, "prev": "0" * 64, "body": body, "hash": _digest(0, 1.0, "0" * 64, body)}
    path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    ChainLog(path).verify()
    return path


@pytest.mark.parametrize("body", ["{", DEEP, "[1]", "7"], ids=["sin-cerrar", "anidado", "lista", "numero"])
def test_a_chain_body_that_is_not_an_object_is_a_typed_error(tmp_path, body):
    path = _chain(tmp_path / "log", body)
    with pytest.raises(IntegrityError, match="cuerpo"):
        body_of(ChainLog(path).entries()[0])
    for read in (lambda: Ledger(path)._state(), lambda: gates.strictest_baseline(ChainLog(path))):
        with pytest.raises(IntegrityError, match="cuerpo"):
            read()


@pytest.mark.parametrize("body", ["{}", '{"incident_id": 5}', '{"incident_id": [1]}'])
def test_an_incident_without_an_identifier_is_a_typed_error(tmp_path, body):
    with pytest.raises(IntegrityError, match="identificador"):
        Ledger(_chain(tmp_path / "log", body))._state()


@pytest.mark.parametrize("body", ['{"thresholds": [1]}', '{"thresholds": "x"}'])
def test_recorded_thresholds_that_are_not_an_object_are_not_silently_skipped(tmp_path, body):
    with pytest.raises(IntegrityError, match="umbrales"):
        gates.strictest_baseline(ChainLog(_chain(tmp_path / "log", body)))


@pytest.mark.parametrize("text", ["{", DEEP, "[1]", "null"], ids=["sin-cerrar", "anidado", "lista", "nulo"])
def test_a_damaged_gates_file_is_a_typed_error(tmp_path, text):
    (tmp_path / "gates.json").write_text(text, encoding="utf-8")
    with pytest.raises(QCEError, match="gates.json"):
        gates.load_thresholds(tmp_path)


KEY = b"k" * 32
EVENTS = {"abrir": {"quien"}}


def test_a_journal_entry_with_a_lone_surrogate_is_a_typed_error(tmp_path):
    (tmp_path / "diario").write_text('{"data": {"at": 1, "quien": "\\ud800"}, "mac": "00", "n": 0, "type": "abrir"}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match="ilegible"):
        Journal(tmp_path / "diario", KEY, EVENTS).read()


@pytest.mark.parametrize("count", [2**64, 2**200])
def test_an_anchor_with_a_count_that_does_not_fit_is_a_typed_error(tmp_path, count):
    (tmp_path / "ancla").write_text(json.dumps({"n": count, "mac": "00", "tag": "00"}), encoding="utf-8")
    with pytest.raises(IntegrityError, match="dañada"):
        Journal(tmp_path / "diario", KEY, EVENTS, anchor=tmp_path / "ancla").read()


def test_the_largest_count_that_fits_reaches_the_authentication_check(tmp_path):
    (tmp_path / "ancla").write_text(json.dumps({"n": 2**64 - 1, "mac": "00", "tag": "00"}), encoding="utf-8")
    with pytest.raises(IntegrityError, match="no está autenticada"):
        Journal(tmp_path / "diario", KEY, EVENTS, anchor=tmp_path / "ancla").read()
