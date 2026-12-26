"""Casos hallados por `tools/fuzz_readers.py`: un archivo dañado o una respuesta hostil se RECHAZAN con un error propio; nunca tumban el programa."""
import hashlib
import http.client
import json
import ssl
import types

import pytest

from qce.core.chainlog import ChainLog
from qce.core.errors import IntegrityError, QCEError
from qce.key_management.vault import EpochAnchor
from qce.pqc.hybrid import STANDARD, HybridSigPrivateKey
from qce.qkd import etsi014_emulator
from qce.qkd.contract import QKDDeviceError
from qce.qkd.etsi014 import Etsi014Adapter
from qce.qkd.etsi014_emulator import EmulatedKME
from qce.recovery import release
from qce.sealed.journal import Journal
from qce.security import approvals
from qce.transport import pki
from qce.transport.crl import CrlPin, CrlRejected

DEEP = b"[" * 200_000   # JSON válido hasta donde llega y tan anidado que `json` agota la pila (RecursionError, no ValueError)
RID = "ab" * 8


def test_a_deeply_nested_epoch_anchor_is_damage_not_a_crash(tmp_path):
    (tmp_path / "epoch").write_bytes(DEEP)
    with pytest.raises(IntegrityError):
        EpochAnchor(tmp_path / "epoch").read()


@pytest.mark.parametrize("where", ["diario", "ancla"])
def test_a_deeply_nested_journal_or_anchor_is_damage_not_a_crash(tmp_path, where):
    journal = Journal(tmp_path / "diario", b"k" * 32, {"abrir": {"quien"}}, anchor=tmp_path / "ancla")
    with journal.transaction() as (_, note):
        note("abrir", {"quien": "a"})
    (tmp_path / where).write_bytes(DEEP + b"\n")
    with pytest.raises(IntegrityError):
        journal.read()


def test_a_deeply_nested_line_in_the_chain_log_is_damage_not_a_crash(tmp_path):
    (tmp_path / "log").write_bytes(DEEP + b"\n")
    with pytest.raises(IntegrityError):
        ChainLog(tmp_path / "log").verify()


@pytest.mark.parametrize("field", ["prev", "body", "hash"])
def test_a_lone_surrogate_in_the_chain_log_is_damage_not_a_crash(tmp_path, field):
    log = ChainLog(tmp_path / "log")
    log.append({"kind": "a"})
    entry = json.loads((tmp_path / "log").read_text())
    (tmp_path / "log").write_text(json.dumps({**entry, field: "\ud800"}) + "\n")
    with pytest.raises(IntegrityError):
        log.verify()


def _trust(root, public_key):
    (root / "trust").mkdir(parents=True)
    (root / "reviews").mkdir()
    (root / "trust" / "registry.json").write_text(json.dumps({"p": {"role": "approver", "public_key": public_key.hex()}}))


@pytest.mark.parametrize("verdict", ["accept", "reject"])
@pytest.mark.parametrize("junk", [DEEP, b"not hex", b"abc"])
def test_a_junk_statement_neither_counts_nor_breaks_verification(tmp_path, verdict, junk):
    _trust(tmp_path, HybridSigPrivateKey.generate(STANDARD).public_bytes)
    body = junk if junk == DEEP else json.dumps({"role": "approver", "signer": "p", "release_id": RID, "verdict": verdict, "signature": junk.decode()}).encode()
    (tmp_path / "reviews" / f"{RID}.approver.x.{verdict}.json").write_bytes(body)
    assert approvals.valid_statements(tmp_path, RID, "approver") == []
    assert approvals.has_valid_veto(tmp_path, RID, "approver") == []


class Hostile:
    def __init__(self, status, payload):
        self.answer = status, payload

    def request(self, method, path, body=None):
        return self.answer


@pytest.mark.parametrize("status", [200, 400, 503])
def test_a_deeply_nested_answer_from_the_kme_is_a_device_error(status):
    adapter = Etsi014Adapter("d", Hostile(status, DEEP), "a", "b", "master", is_simulation=True)
    with pytest.raises(QKDDeviceError):
        adapter.get_health_status()


def test_a_deeply_nested_crl_pin_refuses_every_list(tmp_path):
    (tmp_path / "pin").write_bytes(DEEP)
    with pytest.raises(CrlRejected):
        CrlPin(tmp_path / "pin").check("CN=ca", 1)


@pytest.mark.parametrize("junk", [DEEP, b"{", b"[1]", b"{}", json.dumps({"release_id": RID}).encode(), json.dumps({"release_id": 1, "approver": "p"}).encode()])
def test_a_damaged_stable_marker_stops_the_rollback_with_a_typed_error(tmp_path, junk):
    (tmp_path / "releases").mkdir()
    (tmp_path / "releases" / "STABLE").write_bytes(junk)
    with pytest.raises(IntegrityError):
        release.rollback(tmp_path)


def _manifest(files):
    return json.dumps({"release_id": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16], "files": files}).encode()


@pytest.mark.parametrize("junk", [None, DEEP, b"{", b"[1]", b"{}", json.dumps({"files": [1]}).encode(), _manifest([1]), _manifest({"qce/a.py": 1}), _manifest({"qce/a.py": "é"})])
def test_a_damaged_snapshot_manifest_is_a_typed_error(tmp_path, junk):
    rid = json.loads(junk)["release_id"] if junk and junk.startswith(b'{"release_id"') else RID
    (tmp_path / "releases" / rid / "src" / "qce").mkdir(parents=True)
    (tmp_path / "releases" / rid / "src" / "qce" / "a.py").write_bytes(b"x")  # el archivo existe: la comparación de huellas sí se alcanza
    if junk is not None:
        (tmp_path / "releases" / rid / "manifest.json").write_bytes(junk)
    with pytest.raises(IntegrityError):
        release.verify_release(tmp_path, rid)


@pytest.fixture
def kme(tmp_path):
    _, ca_key, ca = pki.issue_ca(tmp_path)
    server_cert, server_key = pki.issue_leaf(tmp_path, ca_key, ca, "kme.lab", server=True)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(str(server_cert), str(server_key))
    server.verify_mode = ssl.CERT_REQUIRED
    server.load_verify_locations(str(tmp_path / "ca.pem"))
    running = EmulatedKME(server, "sae-master", "sae-slave").start()

    def post(sae, op, raw):
        cert, key = pki.issue_leaf(tmp_path, ca_key, ca, sae, server=False)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.minimum_version = ssl.TLSVersion.TLSv1_3
        client.load_verify_locations(str(tmp_path / "ca.pem"))
        client.check_hostname = False
        client.load_cert_chain(str(cert), str(key))
        connection = http.client.HTTPSConnection("127.0.0.1", running.port, context=client, timeout=10)
        try:
            other = "sae-slave" if sae == "sae-master" else "sae-master"
            connection.request("POST", f"/api/v1/keys/{other}/{op}", body=raw)
            answer = connection.getresponse()
            return answer.status, json.loads(answer.read())
        finally:
            connection.close()
    yield post
    running.close()


@pytest.mark.parametrize("sae,op,raw", [
    ("sae-master", "enc_keys", b"[" * 60_000), ("sae-master", "enc_keys", b"[1]"), ("sae-master", "enc_keys", b"7"),
    ("sae-slave", "dec_keys", b'{"key_IDs": 5}'), ("sae-slave", "dec_keys", b'{"key_IDs": [{"key_ID": [1]}]}')])
def test_the_emulated_kme_answers_400_to_a_malformed_body_instead_of_dropping_the_connection(kme, sae, op, raw):
    status, body = kme(sae, op, raw)
    assert status == 400 and body["message"]


def test_the_emulated_kme_answers_400_when_parsing_exhausts_the_stack(kme, monkeypatch):
    """Que un cuerpo de 64 KiB agote la pila del hilo depende de la plataforma (3.13 sí; 3.14 en macOS no): aquí se provoca el fallo para probar que se atiende."""
    def exhausted(raw):
        raise RecursionError("demasiado anidado")
    monkeypatch.setattr(etsi014_emulator, "json", types.SimpleNamespace(loads=exhausted, dumps=json.dumps))
    status, body = kme("sae-master", "enc_keys", b"{}")
    assert status == 400 and "JSON" in body["message"]
