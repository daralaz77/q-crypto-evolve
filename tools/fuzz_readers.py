"""Fuzzing de los lectores de datos externos: todo lo que no sea un error propio (QCEError) es un cierre inesperado y el guion sale con 1.

Uso: python tools/fuzz_readers.py                      (rápido, el que corre en CI)
     ROUNDS=3000 SEED=7 python tools/fuzz_readers.py   (más a fondo, otra semilla)

El emisor del sobre se trata como hostil (firma bien cabeceras rotas). Los mensajes de QCE1, TLS-PSK y SLH-DSA tienen su propio fuzzing en tests/test_fuzz*.py."""
import collections, copy, json, os, random, shutil, sys, tempfile, traceback
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from qce.core.errors import QCEError
from qce.sealed import envelope as E, keys
from qce.sealed.journal import Journal
from qce.pqc.hybrid import LEVELS, HybridSigPrivateKey
from qce.security import approvals as A
from qce.core.chainlog import ChainLog, _digest
from qce.key_management import vault as V

rng = random.Random(int(os.environ.get("SEED", "1")))
ROUNDS = int(os.environ.get("ROUNDS", "600"))
found = {}
runs = collections.Counter()
DEEP = b"[" * 200000
WEIRD = [None, True, 1, -1, 1.5, "", "x", "\ud800", "zz", "00", [], [1], {}, {"a": 1}, 10**30, float("inf"), float("nan"), "é", "A" * 5000]

def check(target, fn, *a):
    runs[target] += 1
    try:
        fn(*a)
    except QCEError:
        pass
    except BaseException as e:
        if isinstance(e, KeyboardInterrupt): raise
        tb = [f for f in traceback.extract_tb(e.__traceback__) if "/qce/" in f.filename]
        where = f"{Path(tb[-1].filename).name}:{tb[-1].lineno}" if tb else "?"
        found.setdefault((target, type(e).__name__, where), str(e)[:90])

def mutate_bytes(b):
    b = bytearray(b)
    for _ in range(rng.choice((1, 1, 2, 4, 16))):
        op = rng.randrange(6)
        i = rng.randrange(len(b) + 1)
        if op == 0 and b: b[i % len(b)] ^= 1 << rng.randrange(8)
        elif op == 1: del b[i:]
        elif op == 2: b[i:i] = os.urandom(rng.randrange(1, 9))
        elif op == 3: b[i:i + rng.randrange(1, 40)] = b""
        elif op == 4: b[i:i] = rng.choice([b"[", b"{", b'"', b"\\ud800", b"1e999", b"\xff", b"\x00", b"null", b","])
        else: b[i:i + 4] = rng.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"])
    return bytes(b)

def paths(o, p=()):
    yield p
    for k, v in (o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()):
        yield from paths(v, p + (k,))

def mutate_json(obj):
    o = copy.deepcopy(obj)
    for _ in range(rng.choice((1, 1, 2, 3))):
        ps = list(paths(o)); p = rng.choice(ps)
        w = copy.deepcopy(rng.choice(WEIRD))
        if not p: return w
        t = o
        for k in p[:-1]: t = t[k]
        if rng.random() < 0.1 and isinstance(t, dict): del t[p[-1]]
        else: t[p[-1]] = w
    return o

def dumps(o):
    return json.dumps(o, sort_keys=True, ensure_ascii=rng.random() < 0.5).encode("utf-8", "surrogatepass")

def blob(valid):
    r = rng.random()
    if r < 0.02: return DEEP
    if r < 0.5: return dumps(mutate_json(json.loads(valid)))
    if r < 0.95: return mutate_bytes(valid)
    return os.urandom(rng.randrange(0, 200))

d = Path(tempfile.mkdtemp())
lv = LEVELS["standard"]
sender, req = HybridSigPrivateKey.generate(lv), HybridSigPrivateKey.generate(lv)
opener, cust = E.SUITES["standard"].generate(), E.SUITES["standard"].generate()
(d / "doc").write_bytes(b"x" * 100)
lock = E.Lock.generate("c")
files = {}
for h in (False, True):
    files[h] = d / f"f{h}.qsel"
    E.seal(d / "doc", files[h], sender, [E.Group("g", 1, (cust.public_bytes,))], [req.public_bytes], locks=[lock], hidden=h)
hd = E.read_header(files[False], sender.public_bytes)
request = E.request_open(files[False], sender.public_bytes, req, opener.public_bytes, "m")
contrib = E.contribute(files[False], sender.public_bytes, cust, request)
token = dumps({"v": 3, "file": hd.digest.hex(), "id": hd.data["locks"][0]["id"], "key": E._b64(lock.file_key(bytes.fromhex(hd.data["sid"])))})
whole = files[False].read_bytes()
mut = d / "m.qsel"

def signed(raw):
    """Un emisor malicioso: cabecera cualquiera, bien firmada."""
    prefix = E.MAGIC + len(raw).to_bytes(4, "big") + raw
    return prefix + sender.sign(prefix, E.CTX_HEADER)

for i in range(ROUNDS):
    h = bool(i % 2)
    base = E.read_header(files[h], sender.public_bytes).raw
    raw = blob(base)
    if 2 <= len(raw) <= E.MAX_HEADER:
        mut.write_bytes(signed(raw) + files[h].read_bytes()[-(lv.sig_len + 200):])
        check("cabecera-firmada", E.read_header, mut, sender.public_bytes)
        check("cabecera-firmada/verificar", E.verify_file, mut, sender.public_bytes)
        check("cabecera-firmada/custodio", E.contribute, mut, sender.public_bytes, cust, request)
    mut.write_bytes(mutate_bytes(whole) if rng.random() < 0.9 else os.urandom(rng.randrange(0, 500)))
    check("archivo/abrir", E.open_sealed, mut, d / f"o{i}", sender.public_bytes, opener, [contrib], [token])
    check("solicitud", E.inspect_request, hd, blob(request))
    check("contribucion", E._check_contribution, hd, blob(contrib), opener)
    check("ficha", E._lock_keys, hd, [blob(token)])

keys.save_public(d / "p.pub", keys.CUSTODIO, "standard", cust.public_bytes)
keys.save_secret(d / "s.key", "candado", bytes(32), "x" * 12, n=2**14)
pub, sec = (d / "p.pub").read_bytes(), (d / "s.key").read_bytes()
for i in range(ROUNDS):
    (d / "m.pub").write_bytes(blob(pub)); check("clave-publica", keys.load_public, d / "m.pub", keys.CUSTODIO)
    if i % 10 == 0:
        (d / "m.key").write_bytes(blob(sec)); check("clave-secreta", keys.load_secret, d / "m.key", "candado", "y" * 12)

J = d / "j" / "diario"
events = {"abrir": {"quien"}}
jr = Journal(J, b"k" * 32, events, anchor=d / "j" / "ancla")
with jr.transaction() as (_, add):
    add("abrir", {"quien": "a"})
jr.head()
good_j, good_a = J.read_bytes(), (d / "j" / "ancla").read_bytes()
for _ in range(ROUNDS):
    which = rng.random() < 0.5
    J.write_bytes(good_j if which else blob(good_j.strip()) + b"\n")
    (d / "j" / "ancla").write_bytes(blob(good_a) if which else good_a)
    check("diario", jr.read)

log = ChainLog(d / "c" / "log")
log.append({"kind": "a"})
good_c = (d / "c" / "log").read_bytes()
for _ in range(ROUNDS):
    (d / "c" / "log").write_bytes(blob(good_c.strip()) + b"\n")
    check("registro-encadenado", log.verify)

anchor = V.EpochAnchor(d / "epoch")
for _ in range(ROUNDS):
    (d / "epoch").write_bytes(blob(b'{"epoch": 3}')); check("ancla-epoch", anchor.read)

# declaraciones firmadas y registro de confianza
root = d / "root"; (root / "reviews").mkdir(parents=True); (root / "trust").mkdir()
pubhex = sender.public_bytes.hex()
(root / "trust" / "registry.json").write_text(json.dumps({"p": {"role": "approver", "public_key": pubhex}}), encoding="utf-8")
rid = "ab" * 8
for verdict in ("accept", "reject"):
    valid = dumps({"role": "approver", "signer": "p", "release_id": rid, "verdict": verdict, "signature": "00" * 10, "sequence": 1})
    f = root / "reviews" / f"{rid}.approver.x.{verdict}.json"
    for _ in range(ROUNDS):
        f.write_bytes(blob(valid)); check(f"declaracion-{verdict}", A.valid_statements, root, rid, "approver")
    f.unlink()

# el propio registro de confianza, el libro de incidentes, el historial de umbrales y gates.json
from qce.learning.ledger import Ledger
from qce.evolve import gates as G
reg_file = root / "trust" / "registry.json"
good_r = reg_file.read_bytes()
for _ in range(ROUNDS):
    reg_file.write_bytes(blob(good_r)); check("registro-de-confianza", A.valid_statements, root, rid, "approver")
reg_file.write_bytes(good_r)
for target, body, read in (("libro-de-incidentes", {"incident_id": "INC-1", "status": "abierto"}, lambda p: Ledger(p)._state()),
                           ("historial-de-umbrales", {"thresholds": {"min_tests": 1}}, lambda p: G.strictest_baseline(ChainLog(p)))):
    for i in range(ROUNDS // 4):
        p = d / target / str(i)
        ChainLog(p).append(body)
        entry = json.loads(p.read_text(encoding="utf-8"))
        text = blob(dumps(body)).decode("utf-8", "replace")
        ts = entry["ts"]
        p.write_text(json.dumps({"i": 0, "ts": ts, "prev": entry["prev"], "body": text, "hash": _digest(0, ts, entry["prev"], text)}) + "\n", encoding="utf-8")
        check(target, read, p)
(d / "th").mkdir()
good_t = dumps(G.DEFAULT_THRESHOLDS)
for _ in range(ROUNDS):
    (d / "th" / "gates.json").write_bytes(blob(good_t)); check("umbrales", G.load_thresholds, d / "th")

# respuestas de un KME hostil
from qce.qkd import etsi014 as K
class T:
    def __init__(self, status, payload): self.a = (status, payload)
    def request(self, *a, **k): return self.a
cls = next(v for v in vars(K).values() if isinstance(v, type) and hasattr(v, "_parse_keys"))
ad = cls.__new__(cls); ad._bits, ad._peer = 256, "s"
good_s = dumps({"key_size": 256, "stored_key_count": 1, "max_key_count": 1, "max_key_per_request": 1, "max_key_size": 256, "min_key_size": 256})
good_k = dumps({"keys": [{"key_ID": "00000000-0000-0000-0000-000000000000", "key": "A" * 43 + "="}]})
for _ in range(ROUNDS):
    for status in (200, 400):
        ad._t = T(status, blob(good_s)); check("kme-estado", ad._status)
    ad._t = T(200, blob(good_k)); check("kme-claves", lambda: ad._parse_keys(ad._call("GET", "/"), None, 1))

# ancla local de CRL y archivos de la recuperación
from qce.transport.crl import CrlPin
pin = CrlPin(d / "pin.json")
for _ in range(ROUNDS):
    (d / "pin.json").write_bytes(blob(b'{"CN=ca": 3}')); check("ancla-crl", pin.check, "CN=ca", 9)
from qce.recovery import release as R
(root / "releases").mkdir()
good_m = dumps({"release_id": rid, "files": {"qce/a.py": "00" * 32}})
(root / "releases" / rid).mkdir()
for _ in range(ROUNDS):
    (root / "releases" / rid / "manifest.json").write_bytes(blob(good_m)); check("manifiesto", R.verify_release, root, rid)
    (root / "releases" / "STABLE").write_bytes(blob(dumps({"release_id": rid, "approver": "p"}))); check("marcador-estable", R.rollback, root)

shutil.rmtree(d, ignore_errors=True)
print("ejecuciones:", sum(runs.values()), "en", len(runs), "lectores")
for k, v in sorted(found.items()): print("CIERRE", *k, "|", v)
print("cierres inesperados distintos:", len(found))
sys.exit(1 if found else 0)
