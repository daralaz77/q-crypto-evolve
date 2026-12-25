"""Frases de contraseña y Unicode: «camión» con la «ó» compuesta o descompuesta se ve igual pero son bytes distintos (cambia según el teclado o el equipo).

Se guarda siempre en NFC. Al abrir se prueban también la forma escrita y NFD, para las claves creadas antes de normalizar.
"""
from __future__ import annotations

import unicodedata


def normalize(passphrase: str) -> str:
    return unicodedata.normalize("NFC", passphrase)


def forms(passphrase: str) -> list[str]:
    """Formas a probar al abrir, sin repetir. Una frase sin tildes ni «ñ» da una sola."""
    return list(dict.fromkeys((normalize(passphrase), passphrase, unicodedata.normalize("NFD", passphrase))))
