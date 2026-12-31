"""Ronda 9 de auditoría (2026-12-30): lectura línea por línea con ojos de ingeniero de transmisión de datos. Cada prueba falla sin su corrección.

El más grave: la CRL se comprobaba leyendo solo su primer bloque, pero OpenSSL cargaba el archivo ENTERO: un certificado añadido detrás pasaba a ser una CA.
Los demás: flujo desplazado tras un plazo agotado, memoria liberada usada después de cerrar, clave QKD retenida byte a byte, conexiones sin cerrar y errores sin traducir.
"""
import hashlib
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import warnings
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from qce.core import chainlog
from qce.core import openssl_ffi as ffi
from qce.core.errors import KeyStateError, MalformedMessage
from qce.evolve import review_package
from qce.key_management.keystore import KeyStore
from qce.qkd import etsi014
from qce.qkd.sources import OneTimeKeys
from qce.transport import custody, pki, tls13
from qce.transport import crl as crl_module
from qce.transport import qkd_layer as Q
from qce.transport import tls13_psk as P

ROOT = Path(__file__).resolve().parent.parent
SCEN = ROOT / "tests" / "round9_scenarios.py"
KID, KEY = b"qkd-key-0001", bytes(range(32))

try:
    P._load()
    HAVE_LIB = True
except ffi.OpenSslUnavailable:
    HAVE_LIB = False
needs_lib = pytest.mark.skipif(not HAVE_LIB, reason="sin OpenSSL ≥ 3.5 utilizable")


def scenario(name):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    r = subprocess.run([sys.executable, str(SCEN), name], capture_output=True, text=True, timeout=90, env=env, cwd=ROOT)
    assert r.returncode == 0, f"el proceso terminó con {r.returncode}: {r.stderr[-800:]}"
    return json.loads(r.stdout.strip().splitlines()[-1])


# ---- la lista de revocación no puede traer una CA escondida ------------------------------------------------------------------

def lab(tmp_path):
    """Una CA buena con su servidor y un cliente legítimo; otra CA, ajena, con su propio «intruso»."""
    good, evil = tmp_path / "good", tmp_path / "evil"
    good.mkdir()
    evil.mkdir()
    ca, ck, cc = pki.issue_ca(good, cn="CA buena")
    other_ca, ek, ec = pki.issue_ca(evil, cn="CA ajena")
    files = {"ca": ca, "server": pki.issue_leaf(good, ck, cc, "srv", server=True), "client": pki.issue_leaf(good, ck, cc, "cliente", server=False),
             "intruder": pki.issue_leaf(evil, ek, ec, "intruso", server=False), "crl": pki.issue_crl(good, ck, cc, []), "tmp": tmp_path}
    files["payload"] = other_ca.read_bytes() + pki.issue_crl(evil, ek, ec, []).read_bytes()
    return files


def server_of(files, crl):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*files["server"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(files["ca"])
    tls13._apply_crl(ctx, crl, files["ca"], None)
    return ctx


def accepts(server, files, who):
    """¿Completa el servidor el apretón con el certificado de `who`? En memoria: sin red."""
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(files["ca"])
    client.load_cert_chain(*files[who])
    ci, co, si, so = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c, s = client.wrap_bio(ci, co, server_hostname="srv"), server.wrap_bio(si, so, server_side=True)
    done = set()
    try:
        for _ in range(10):
            for name, end in (("c", c), ("s", s)):
                try:
                    end.do_handshake()
                    done.add(name)
                except ssl.SSLWantReadError:
                    pass
                si.write(co.read())
                ci.write(so.read())
    except ssl.SSLError:
        return False
    return done == {"c", "s"}


def test_a_certificate_hidden_in_the_crl_file_is_never_trusted(tmp_path):
    files = lab(tmp_path)
    assert accepts(server_of(files, files["crl"]), files, "client")
    assert not accepts(server_of(files, files["crl"]), files, "intruder")
    poisoned = tmp_path / "envenenada.pem"
    poisoned.write_bytes(files["crl"].read_bytes() + files["payload"])
    with pytest.raises(crl_module.CrlRejected, match="algo más que una CRL"):
        crl_module.check_crl(poisoned, files["ca"])
    with pytest.raises(crl_module.CrlRejected):
        server_of(files, poisoned)


def test_only_the_list_that_was_checked_is_loaded_even_if_the_file_changes_afterwards(tmp_path, monkeypatch):
    files = lab(tmp_path)
    real = crl_module.checked_crl

    def check_then_swap(path, *args, **kwargs):
        result = real(path, *args, **kwargs)
        Path(path).write_bytes(Path(path).read_bytes() + files["payload"])   # alguien cambia el archivo justo después de comprobarlo
        return result
    monkeypatch.setattr(crl_module, "checked_crl", check_then_swap)
    server = server_of(files, files["crl"])
    assert accepts(server, files, "client") and not accepts(server, files, "intruder")


# ---- un mensaje a medias no puede convertirse en otro mensaje ----------------------------------------------------------------

def sockets(timeout=0.3):
    a, b = socket.socketpair()
    a.settimeout(timeout)
    return a, b


HIDDEN = struct.pack(">I", 5) + b"FALSO"   # el contenido de un mensaje que, leído desde la mitad, parece otro mensaje


def test_after_a_timeout_in_the_middle_of_a_message_nothing_else_is_read():
    a, b = sockets()
    b.sendall(struct.pack(">I", len(HIDDEN)))
    with pytest.raises(TimeoutError):
        tls13.recv_frame(a)
    b.sendall(HIDDEN)
    with pytest.raises(MalformedMessage, match="a mitad"):
        tls13.recv_frame(a)
    a.close()
    b.close()


def test_an_oversized_message_also_leaves_the_reading_side_unusable_but_not_the_writing_side():
    a, b = sockets()
    b.sendall(struct.pack(">I", 100) + HIDDEN)
    with pytest.raises(MalformedMessage, match="máximo"):
        tls13.recv_frame(a, max_size=10)
    with pytest.raises(MalformedMessage, match="a mitad"):
        tls13.recv_frame(a)
    tls13.send_frame(a, b"sigo pudiendo contestar")
    assert tls13.recv_frame(b) == b"sigo pudiendo contestar"
    a.close()
    b.close()


def test_a_timeout_before_anything_arrives_can_be_retried():
    a, b = sockets()
    with pytest.raises(TimeoutError):
        tls13.recv_frame(a)
    b.sendall(struct.pack(">I", 4) + b"hola")
    assert tls13.recv_frame(a) == b"hola"
    a.close()
    b.close()


class StuckSocket:
    """Falla la primera vez que se envía (no se sabe cuánto salió)."""

    def __init__(self):
        self.sent, self.fail = [], True

    def sendall(self, data):
        if self.fail:
            self.fail = False
            raise TimeoutError("a medias")
        self.sent.append(data)


def test_after_a_failed_send_nothing_else_is_written():
    sock = StuckSocket()
    with pytest.raises(TimeoutError):
        tls13.send_frame(sock, b"uno")
    with pytest.raises(MalformedMessage, match="a mitad"):
        tls13.send_frame(sock, b"dos")
    assert sock.sent == []


def test_a_message_refused_for_its_size_does_not_spoil_the_connection():
    sock = StuckSocket()
    sock.fail = False
    with pytest.raises(MalformedMessage, match="demasiado grande"):
        tls13.send_frame(sock, bytes(tls13.MAX_FRAME + 1))
    tls13.send_frame(sock, b"ok")
    assert sock.sent == [struct.pack(">I", 2) + b"ok"]


def test_a_total_deadline_cuts_a_reader_whatever_the_socket_timeout_is():
    a, b = sockets(timeout=8)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        tls13.recv_frame(a, deadline=time.monotonic() + 0.3)
    assert time.monotonic() - start < 3
    with pytest.raises(TimeoutError, match="total"):
        tls13.recv_frame(a, deadline=time.monotonic() - 1)
    a.close()
    b.close()


# ---- QIL1: la clave reservada se suelta en un plazo TOTAL y nadie manda de más -----------------------------------------------

class FakeTls:
    """Un socket normal que dice ser TLS 1.3: aquí solo se mide el apretón de la capa."""

    def __init__(self, sock):
        self._sock = sock

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def version(self):
        return "TLSv1.3"

    def get_channel_binding(self, kind):
        return b"b" * 32


class Spy(OneTimeKeys):
    def __init__(self, keys):
        super().__init__(keys)
        self.log = []

    def reserve(self, kid):
        self.log.append("reserve")
        return super().reserve(kid)

    def release(self, kid):
        self.log.append("release")
        super().release(kid)


def serve_layer(attack):
    a, b = socket.socketpair()
    b.settimeout(8)
    keys = Spy({KID: KEY})
    t = threading.Thread(target=attack, args=(a,), daemon=True)
    t.start()
    start = time.monotonic()
    try:
        Q.server_layer(FakeTls(b), keys, b"certificado")
        outcome = "completado"
    except Exception as exc:  # noqa: BLE001  (se comprueba cuál)
        outcome = f"{type(exc).__name__}: {exc}"
    seconds = time.monotonic() - start
    b.close()
    t.join(5)
    a.close()
    return outcome, seconds, keys.log


def framed(payload):
    return struct.pack(">I", len(payload)) + payload


def drip(a, pieces=12):
    for _ in range(pieces):
        time.sleep(0.2)
        try:
            a.sendall(b"z")
        except OSError:
            return


def test_drip_feeding_the_confirmation_does_not_keep_the_key_past_the_total_deadline(monkeypatch):
    monkeypatch.setattr(Q, "HANDSHAKE_TIMEOUT", 0.6)

    def attack(a):
        a.sendall(framed(Q.encode_hello(KID, b"n" * Q.NONCE_LEN)))
        a.sendall(struct.pack(">I", Q.TAG_LEN))
        drip(a)
    outcome, seconds, log = serve_layer(attack)
    assert outcome.startswith("TimeoutError") and seconds < 1.8 and log == ["reserve", "release"]


def test_drip_feeding_the_hello_is_cut_too(monkeypatch):
    monkeypatch.setattr(Q, "HANDSHAKE_TIMEOUT", 0.6)

    def attack(a):
        a.sendall(struct.pack(">I", Q.HELLO_MAX))
        drip(a)
    outcome, seconds, log = serve_layer(attack)
    assert outcome.startswith("TimeoutError") and seconds < 1.8 and log == []


def test_the_handshake_refuses_to_read_more_than_it_needs():
    def big_hello(a):
        a.sendall(struct.pack(">I", Q.HELLO_MAX + 1))
        drip(a, 3)
    outcome, _, log = serve_layer(big_hello)
    assert "máximo" in outcome and log == []

    def big_confirmation(a):
        a.sendall(framed(Q.encode_hello(KID, b"n" * Q.NONCE_LEN)))
        a.sendall(struct.pack(">I", Q.TAG_LEN + 1))
        drip(a, 3)
    outcome, _, log = serve_layer(big_confirmation)
    assert "máximo" in outcome and log == ["reserve", "release"]


# ---- TLS con PSK y HSM: cerrar no puede tumbar el proceso --------------------------------------------------------------------

@needs_lib
def test_a_closed_connection_says_so_instead_of_touching_freed_memory():
    r = scenario("use_after_close")
    assert "cerrada" in r["send"] and "cerrada" in r["recv"] and r["attrs"] == ["", "", "", False]
    assert r["touched"] == []   # ni una llamada a OpenSSL con el objeto ya liberado


@needs_lib
def test_closing_from_another_thread_wakes_the_reader_cleanly():
    r = scenario("close_while_reading")
    assert "cerrada" in r["recv"] and r["seconds"] < 10


@needs_lib
def test_an_hsm_context_that_was_closed_refuses_new_connections():
    assert "cerrado" in scenario("hsm_accept_after_close")["accept"]


def psk_pair(source=None):
    a, b = socket.socketpair()
    out = {}

    def serve():
        try:
            out["server"] = P.accept(b, source or OneTimeKeys({KID: KEY}))
        except Exception as exc:  # noqa: BLE001
            out["error"] = exc
    t = threading.Thread(target=serve)
    t.start()
    client = P.connect(a, KID, KEY)
    t.join(10)
    return client, out, b


@needs_lib
def test_a_psk_message_left_halfway_is_never_reinterpreted():
    client, out, _ = psk_pair()
    server = out["server"]
    with pytest.raises(TimeoutError):
        client.recv_frame(timeout=0.3)          # aún no hay nada: se puede reintentar
    server.send_frame(b"primero")
    assert client.recv_frame(timeout=3) == b"primero"
    server._write_all(struct.pack(">I", len(HIDDEN)), 3)
    with pytest.raises(TimeoutError):
        client.recv_frame(timeout=0.3)
    server._write_all(HIDDEN, 3)
    with pytest.raises(MalformedMessage, match="a mitad"):
        client.recv_frame(timeout=3)
    client.close()
    server.close()


@needs_lib
def test_a_psk_send_that_failed_is_not_followed_by_another(monkeypatch):
    client, out, _ = psk_pair()
    real = client._write_all

    def stuck(data, timeout):
        monkeypatch.setattr(client, "_write_all", real)
        raise TimeoutError("a medias")
    monkeypatch.setattr(client, "_write_all", stuck)
    with pytest.raises(TimeoutError):
        client.send_frame(b"uno")
    with pytest.raises(MalformedMessage, match="a mitad"):
        client.send_frame(b"dos")
    client.close()
    out["server"].close()


@needs_lib
def test_if_the_key_cannot_be_confirmed_the_accepted_connection_is_closed():
    class Expiring(OneTimeKeys):
        def commit(self, kid):
            raise KeyStateError("caducó entre reservar y confirmar")
    client, out, server_socket = psk_pair(Expiring({KID: KEY}))
    assert isinstance(out["error"], KeyStateError) and server_socket.fileno() == -1
    client.close()


# ---- KME, certificados, registro y paquete de revisión ------------------------------------------------------------------------

class PassThrough:
    def wrap_socket(self, raw, server_hostname=None):
        return raw


@pytest.mark.parametrize("answer,category", [
    (b"ESTO NO ES HTTP\r\n\r\n", etsi014.ErrorCategory.INVALID_RESPONSE),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\ncorto", etsi014.ErrorCategory.INVALID_RESPONSE),
    (b"", etsi014.ErrorCategory.CONNECTION_FAILURE),   # cortar sin contestar sigue siendo un fallo de conexión
])
def test_a_broken_kme_answer_is_reported_as_a_device_error(monkeypatch, answer, category):
    a, b = socket.socketpair()
    b.sendall(answer)
    b.shutdown(socket.SHUT_WR)
    monkeypatch.setattr(etsi014.socket, "create_connection", lambda *args, **kwargs: a)
    with pytest.raises(etsi014.QKDDeviceError) as caught:
        etsi014.HttpsTransport("kme", 1, PassThrough(), pin_required=False).request("GET", "/x")
    assert caught.value.category is category
    b.close()


def test_installing_a_certificate_never_leaves_half_a_file(tmp_path, monkeypatch):
    store = KeyStore()
    keeper = custody.TlsKeyCustody(store, tmp_path / "certs")
    _, ca_key, ca_cert = pki.issue_ca(tmp_path)
    kid = keeper.provision_with_lab_ca(ca_key, ca_cert, "localhost", 3600)
    installed = tmp_path / "certs" / f"{kid}.pem"
    before = installed.read_bytes()
    assert installed.stat().st_mode & 0o777 == 0o644
    csr = custody.x509.load_pem_x509_csr(keeper.csr_pem(kid, "localhost"))
    renewed = pki.sign_csr(ca_key, ca_cert, csr).public_bytes(serialization.Encoding.PEM)

    def power_cut(*args):
        raise OSError("corte")
    monkeypatch.setattr(os, "replace", power_cut)
    with pytest.raises(OSError):
        keeper.install_certificate(kid, renewed, "localhost")
    assert installed.read_bytes() == before and sorted(p.name for p in installed.parent.iterdir()) == [installed.name]


def test_a_new_log_file_is_made_durable_once(tmp_path, monkeypatch):
    synced = []
    monkeypatch.setattr(chainlog, "fsync_dir", synced.append)
    log = chainlog.ChainLog(tmp_path / "log.jsonl")
    log.append({"a": 1})
    log.append({"a": 2})
    assert synced == [tmp_path]


def package(tmp_path, entries):
    path = tmp_path / "p.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")   # zipfile avisa del nombre repetido: es justo lo que se quiere construir
        with zipfile.ZipFile(path, "w") as z:
            for name, content in entries:
                z.writestr(name, content)
    return path


MANIFEST = ("MANIFEST.sha256", f"{hashlib.sha256(b'bueno').hexdigest()}  qce/a.py\n")


def test_a_review_package_with_two_files_of_the_same_name_is_flagged(tmp_path):
    assert review_package.verify(package(tmp_path, [("qce/a.py", b"bueno"), MANIFEST])) == []
    problems = review_package.verify(package(tmp_path, [("qce/a.py", b"MALICIOSO"), ("qce/a.py", b"bueno"), MANIFEST]))
    assert problems == ["nombre repetido en el paquete: qce/a.py"]


def test_a_review_package_that_expands_too_much_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(review_package, "MAX_UNPACKED", 100)
    assert review_package.verify(package(tmp_path, [("qce/a.py", bytes(200)), MANIFEST])) == ["el paquete ocupa demasiado descomprimido"]


@pytest.mark.parametrize("content", [b"esto no es un zip", None])
def test_a_damaged_review_package_is_a_problem_not_a_crash(tmp_path, content):
    path = package(tmp_path, [("qce/a.py", b"bueno" * 20), MANIFEST])
    raw = bytearray(path.read_bytes())
    raw[raw.index(b"bueno") + 2] ^= 1   # el contenido ya no coincide con su CRC
    path.write_bytes(content if content is not None else bytes(raw))
    assert review_package.verify(path) == ["el paquete está dañado o no se puede leer"]
