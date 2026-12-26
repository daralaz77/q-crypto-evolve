"""Detalles menores de la revisión: entradas mal formadas dan errores propios, lo escrito llega al disco y el límite de registros por clave."""
import json
import os
import stat

import pytest

from qce.core.atomic import atomic_write
from qce.core.errors import MalformedMessage, PolicyViolation, QCEError
from qce.core.policy import Policy
from qce.pqc.hybrid import STANDARD, HybridSigPrivateKey
from qce.sealed import envelope, keys
from qce.symmetric.aead import SealingKey

WEIRD = [None, True, 1, 1.5, "", "x", [], [1], {}, {"a": 1}, 10**30]


@pytest.fixture(scope="module")
def sealed(tmp_path_factory):
    d = tmp_path_factory.mktemp("menores")
    sender, requester = HybridSigPrivateKey.generate(STANDARD), HybridSigPrivateKey.generate(STANDARD)
    opener, custodian = envelope.SUITES["standard"].generate(), envelope.SUITES["standard"].generate()
    (d / "doc").write_bytes(b"acta")
    groups = [envelope.Group("g", 1, (custodian.public_bytes,))]
    header = envelope.seal(d / "doc", d / "f.qsel", sender, groups, [requester.public_bytes], locks=[envelope.Lock.generate("c")])
    return d, sender, requester, opener, custodian, header


@pytest.mark.parametrize("field", ["v", "level", "kem", "aead", "sid", "sender", "need", "groups", "commit", "openers", "locks"])
@pytest.mark.parametrize("weird", WEIRD)
def test_a_header_field_of_the_wrong_type_is_a_typed_error(sealed, field, weird):
    header = sealed[5]
    if (field, weird) in (("need", 1), ("locks", [])):
        pytest.skip("valor válido: un grupo necesario, o ningún candado")
    with pytest.raises(QCEError):
        envelope._check_header({**header.data, field: weird})


@pytest.mark.parametrize("field", ["kind", "level", "algorithm", "public"])
@pytest.mark.parametrize("weird", [w for w in WEIRD if w != ""])
def test_a_public_key_field_of_the_wrong_type_is_a_typed_error(sealed, tmp_path, field, weird):
    keys.save_public(tmp_path / "k.pub", keys.CUSTODIO, "standard", sealed[4].public_bytes)
    broken = {**json.loads((tmp_path / "k.pub").read_text()), field: weird}
    (tmp_path / "m.pub").write_text(json.dumps(broken))
    with pytest.raises((PolicyViolation, MalformedMessage)):
        keys.load_public(tmp_path / "m.pub", keys.CUSTODIO)


@pytest.fixture
def synced(monkeypatch):
    """Los directorios a los que se les pidió llegar al disco."""
    real, seen = os.fsync, []

    def spy(fd):
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            seen.append((info.st_dev, info.st_ino))
        real(fd)
    monkeypatch.setattr(os, "fsync", spy)
    return seen


def _identity(path):
    info = os.stat(path)
    return info.st_dev, info.st_ino


def test_sealing_and_opening_make_the_rename_reach_the_disk(sealed, tmp_path, synced):
    d, sender, requester, opener, custodian, _ = sealed
    out = tmp_path / "sellado"
    out.mkdir()
    envelope.seal(d / "doc", out / "g.qsel", sender, [envelope.Group("g", 1, (custodian.public_bytes,))], [requester.public_bytes])
    assert synced == [_identity(out)]
    request = envelope.request_open(out / "g.qsel", sender.public_bytes, requester, opener.public_bytes, "disco")
    part = envelope.contribute(out / "g.qsel", sender.public_bytes, custodian, request)
    synced.clear()
    envelope.open_sealed(out / "g.qsel", out / "abierto", sender.public_bytes, opener, [part])
    assert synced == [_identity(out)]


def test_a_failed_opening_publishes_and_syncs_nothing(sealed, tmp_path, synced):
    d, sender, _, opener, _, _ = sealed
    with pytest.raises(PolicyViolation):
        envelope.open_sealed(d / "f.qsel", tmp_path / "no", sender.public_bytes, opener, [], [])
    assert synced == [] and not list(tmp_path.iterdir())


def test_small_files_reach_the_disk_too(tmp_path, synced):
    atomic_write(tmp_path / "a", b"x")
    assert synced == [_identity(tmp_path)]


def test_one_key_never_seals_more_records_than_aes_gcm_allows_with_margin():
    assert Policy().max_records_per_key == 2**24
    key = SealingKey("AES-256-GCM", b"k" * 32, b"pfx!")
    key._next = 2**24 - 1
    assert key.seal(b"ultimo", b"")[0] == 2**24 - 1
    with pytest.raises(PolicyViolation, match="rotar"):
        key.seal(b"uno de mas", b"")
