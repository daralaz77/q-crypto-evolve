"""Escenarios que, sin la defensa, matan el proceso (memoria de OpenSSL ya liberada): cada uno corre en un intérprete propio."""
import json
import socket
import sys
import threading
import time

from qce.core.errors import MalformedMessage, PolicyViolation
from qce.qkd.sources import OneTimeKeys
from qce.transport import tls13_psk as P
from qce.transport.hsm_tls import HsmServerContext

KID, KEY = b"qkd-key-0001", bytes(range(32))


def pair():
    a, b = socket.socketpair()
    out = {}
    t = threading.Thread(target=lambda: out.update(server=P.accept(b, OneTimeKeys({KID: KEY}))))
    t.start()
    client = P.connect(a, KID, KEY)
    t.join(10)
    return client, out["server"]


def refused(action):
    try:
        action()
    except (MalformedMessage, PolicyViolation) as exc:
        return str(exc)
    return "NO SE NEGÓ"


class Freed:
    """Ocupa el sitio de libssl tras cerrar: la memoria ya liberada puede devolver «vacío» por casualidad, así que lo que se comprueba es que NO se llame."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def call(*args):
            self.calls.append(name)
            return 0
        return call


def use_after_close():
    client, server = pair()
    client.close()
    client.close()
    client._l = freed = Freed()
    out = {"send": refused(lambda: client.send_frame(b"x")), "recv": refused(lambda: client.recv_frame(timeout=1)),
           "attrs": [client.version, client.group, client.cipher, client.psk_used]}
    out["touched"] = freed.calls
    server.close()
    return out


def close_while_reading():
    client, server = pair()
    threading.Timer(0.3, client.close).start()
    start = time.monotonic()
    out = {"recv": refused(lambda: client.recv_frame(timeout=20)), "seconds": time.monotonic() - start}
    server.close()
    return out


def hsm_accept_after_close():
    context = HsmServerContext.__new__(HsmServerContext)   # sin token: solo importa qué pasa cuando ya está cerrado
    context._lib, context._ctx, context._suite, context._group, context._libctx = P._load(), None, P.CIPHERSUITE, P.GROUP, None
    context.close()
    a, b = socket.socketpair()
    try:
        return {"accept": refused(lambda: context.accept(b, timeout=0.2))}
    finally:
        a.close()
        b.close()


if __name__ == "__main__":
    print(json.dumps(globals()[sys.argv[1]]()))
