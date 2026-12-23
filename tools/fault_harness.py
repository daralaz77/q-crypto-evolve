"""Banco de inyección de fallos POR SOFTWARE para el KEM híbrido y la firma híbrida (nivel estándar y alto).

Qué hace: simula un fallo en un dato (un bit volteado en el texto cifrado, la firma, el mensaje, el contexto o la semilla guardada) y comprueba la
propiedad que importa: ante un dato dañado el sistema (a) rechaza con un error TIPADO (QCEError), o (b) en el KEM, produce un secreto DISTINTO del
original (rechazo implícito de ML-KEM). Nunca debe: lanzar una excepción sin tipo, aceptar una firma dañada, ni devolver el secreto original.

  python tools/fault_harness.py                 # muestra por defecto: 600 bits por caso
  python tools/fault_harness.py --samples 2000 --seed 7

Incluye un CANARIO: un verificador defectuoso que comprueba solo la mitad Ed25519 DEBE dejar pasar daños en la mitad ML-DSA; si el banco no lo detecta,
el instrumento no sirve y sale con 1 (misma idea que el canario de timing_check.py).

LÍMITES (importantes): esto NO es inyección de fallos física (voltaje, láser, reloj, electromagnética): modifica datos en memoria, no la ejecución de la CPU.
No mide si un fallo físico durante la firma filtra la clave (ataques tipo «firma con fallo»). Para eso hace falta hardware y un laboratorio; el protocolo está
en docs/PRUEBAS_FISICAS.md. Un resultado limpio aquí NO prueba resistencia a fallos físicos."""
from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qce.core.errors import AuthenticationFailure, QCEError  # noqa: E402
from qce.pqc import hybrid as H  # noqa: E402

X_LEN = H.X_LEN
# X25519 «sujeta» (clamp, RFC 7748) los bits 0-2 y 254-255 del escalar: dañarlos no cambia el resultado, y es lo correcto.
_CLAMPED = {0, 1, 2, 254, 255}


def _flip(data: bytes, bit: int) -> bytes:
    b = bytearray(data)
    b[bit // 8] ^= 1 << (bit % 8)
    return bytes(b)


def _bits(rng: random.Random, nbytes: int, samples: int) -> list[int]:
    total = nbytes * 8
    return list(range(total)) if samples >= total else sorted(rng.sample(range(total), samples))


def _check_kem(level: H.Level, rng: random.Random, samples: int, out: list[str]) -> dict[str, int]:
    sk = H.HybridKemPrivateKey.generate(level)
    ss, ct = H.hybrid_encapsulate(sk.public_bytes, level)
    n = {"rechazos_tipados": 0, "secreto_distinto": 0}
    for bit in _bits(rng, len(ct), samples):
        try:
            got = sk.decapsulate(_flip(ct, bit))
        except QCEError:
            n["rechazos_tipados"] += 1
        except Exception as exc:  # noqa: BLE001 - justo lo que buscamos: un error sin tipo
            out.append(f"KEM {level.name}: bit {bit} del texto cifrado -> excepción SIN TIPO {type(exc).__name__}")
        else:
            if got == ss:
                out.append(f"KEM {level.name}: bit {bit} del texto cifrado dañado devolvió el secreto ORIGINAL")
            else:
                n["secreto_distinto"] += 1
    # Semilla guardada dañada: la clave resultante no debe abrir lo cifrado a la clave original.
    # La semilla es x(32) || d(32) || z(32). `z` solo se usa para el rechazo implícito (texto cifrado inválido, FIPS 203): dañarla NO cambia el
    # resultado con un texto cifrado válido, y eso es lo correcto; por eso se prueban solo los bits de x y d
    # (y de x, sin los 5 bits que X25519 fija por diseño).
    seed = sk.seed()
    for bit in [b for b in _bits(rng, len(seed), min(samples, 200)) if b < (X_LEN + 32) * 8 and b not in _CLAMPED]:
        try:
            got = H.HybridKemPrivateKey.from_seed(_flip(seed, bit), level).decapsulate(ct)
        except QCEError:
            n["rechazos_tipados"] += 1
        except Exception as exc:  # noqa: BLE001
            out.append(f"KEM {level.name}: bit {bit} de la semilla -> excepción SIN TIPO {type(exc).__name__}")
        else:
            if got == ss:
                out.append(f"KEM {level.name}: bit {bit} de la semilla dañada devolvió el secreto ORIGINAL")
            else:
                n["secreto_distinto"] += 1
    return n


def _flip_verifies(verify, pub: bytes, msg: bytes, sig: bytes, ctx: bytes, level, rng: random.Random, samples: int, label: str, out: list[str]) -> int:
    """Devuelve cuántos daños se rechazaron; añade a `out` cada daño que se ACEPTÓ o que lanzó un error sin tipo."""
    rejected = 0
    cases = [("firma", sig, lambda d: (pub, msg, d, ctx)), ("mensaje", msg, lambda d: (pub, d, sig, ctx)),
             ("contexto", ctx, lambda d: (pub, msg, sig, d)), ("clave pública", pub, lambda d: (d, msg, sig, ctx))]
    for name, data, build in cases:
        for bit in _bits(rng, len(data), samples):
            args = build(_flip(data, bit))
            try:
                verify(args[0], args[1], args[2], args[3], level)
            except QCEError:
                rejected += 1
            except Exception as exc:  # noqa: BLE001
                out.append(f"{label}: bit {bit} de {name} -> excepción SIN TIPO {type(exc).__name__}")
            else:
                out.append(f"{label}: bit {bit} de {name} dañado y la verificación lo ACEPTÓ")
    return rejected


def _check_sig(level: H.Level, rng: random.Random, samples: int, out: list[str]) -> int:
    sk = H.HybridSigPrivateKey.generate(level)
    msg, ctx = b"mensaje de prueba del banco de fallos", b"qce/fault-harness"
    sig = sk.sign(msg, ctx)
    H.hybrid_verify(sk.public_bytes, msg, sig, ctx, level)  # sin daño debe pasar
    return _flip_verifies(H.hybrid_verify, sk.public_bytes, msg, sig, ctx, level, rng, samples, f"firma {level.name}", out)


def _canary(rng: random.Random, samples: int) -> bool:
    """Un verificador que solo mira la mitad Ed25519 DEBE aceptar daños en la mitad ML-DSA. True si el banco lo detecta (el instrumento sirve)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    def half_verify(pub: bytes, msg: bytes, sig: bytes, ctx: bytes, level) -> None:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pub[:32]).verify(sig[:H.ED_SIG], ctx + b"\x00" + msg)
        except InvalidSignature as exc:
            raise AuthenticationFailure("inválida") from exc

    level = H.STANDARD
    sk = H.HybridSigPrivateKey.generate(level)
    msg, ctx = b"canario", b"qce/canary"
    sig = sk.sign(msg, ctx)
    found: list[str] = []
    tail = sig[H.ED_SIG:]
    for bit in _bits(rng, len(tail), min(samples, 200)):
        damaged = sig[:H.ED_SIG] + _flip(tail, bit)
        try:
            half_verify(sk.public_bytes, msg, damaged, ctx, level)
        except QCEError:
            continue
        found.append("aceptado")
    return bool(found)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--samples", type=int, default=600, help="bits dañados por caso (si el dato es más corto, se prueban todos)")
    ap.add_argument("--seed", type=int, default=1, help="semilla del muestreo (reproducible)")
    a = ap.parse_args(argv)
    rng = random.Random(a.seed)
    problems: list[str] = []

    print(f"Banco de fallos por software · muestras={a.samples} · semilla={a.seed}")
    if not _canary(rng, a.samples):
        print("CANARIO NO DETECTADO: el verificador a medias no se descubrió; el banco no sirve.")
        return 1
    print("canario: detectado (el banco distingue un verificador defectuoso)")
    for level in (H.STANDARD, H.HIGH):
        n = _check_kem(level, rng, a.samples, problems)
        print(f"KEM {level.name}: {n['rechazos_tipados']} rechazos tipados, {n['secreto_distinto']} con secreto distinto")
        r = _check_sig(level, rng, a.samples, problems)
        print(f"firma {level.name}: {r} daños rechazados")
    if problems:
        print(f"\nFALLOS ({len(problems)}):")
        for p in problems[:40]:
            print(" -", p)
        return 1
    print("\nOK: ningún daño por software fue aceptado ni lanzó un error sin tipo. (No prueba resistencia a fallos físicos.)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
