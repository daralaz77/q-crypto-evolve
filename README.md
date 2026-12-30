# Q-Crypto Evolve — laboratorio

Plataforma de ingeniería criptográfica evolutiva (skills `q-crypto-evolve` 3.0 y `q-crypto-qkd-adapters` 1.0).
**Estado: laboratorio, sin auditoría externa. Lee `LIMITATIONS.md` antes de confiar en nada.**
Release **v1.2** (rondas de auditoría 3 a 8, 2026-11): puertas G1–G4 en verde (1064 pruebas, 603 mutantes: 597 puntuables detectados, 5 equivalentes declarados); G5 (revisión independiente) **sigue pendiente**, así que el estado es `REVIEW_REQUIRED`. Cambios: [`docs/NOTAS_DEL_RELEASE_1_2.md`](docs/NOTAS_DEL_RELEASE_1_2.md).
En `main` a 2026-12-26 (posterior a la v1.2): G1–G4 en verde con 1724 pruebas y 854/854 mutantes puntuables detectados; G6 firmada por la persona responsable (`release_id` `edfbfa1007f84620`); G5 pendiente.

> **Estado / Status:** laboratorio, sin revisión humana externa. *Research lab; no external human review.* **No usar en producción / Do not use in production.**
>
> **Transparencia sobre IA / AI disclosure:** el código, las pruebas, los modelos formales y la documentación los escribió una instancia de Claude (Anthropic) bajo puertas de verificación (pruebas, mutación, incidentes, paquete de revisión reproducible). La autorización de la persona responsable (G6) se firma por versión; la revisión independiente (G5) sigue **pendiente**. *The code, tests, formal models and documentation were written by an instance of Claude (Anthropic) under verification gates; the maintainer signs gate G6 per release; the independent review (gate G5) is still pending.*
>
> **Licencia / License:** [Apache-2.0](LICENSE) · [NOTICE](NOTICE) · [avisos de terceros](THIRD_PARTY_NOTICES.md) · **Vulnerabilidades / Security:** [SECURITY.md](SECURITY.md)

[![Code DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23584676.svg)](https://doi.org/10.5281/zenodo.23584676) [![Case study DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23583891.svg)](https://doi.org/10.5281/zenodo.23583891)

**Cítalo / Cite:** código [10.5281/zenodo.23584676](https://doi.org/10.5281/zenodo.23584676) (v0.1.0; el DOI del release v1.2 se añadirá al publicarlo) · informe *What an Independent Tool Finds in AI-Written Code Under Verification Gates* [10.5281/zenodo.23583891](https://doi.org/10.5281/zenodo.23583891) · [`CITATION.cff`](CITATION.cff)

**Demo guiada / Guided demo:** <https://daralaz77.github.io/q-crypto-evolve/> (trazas reales, simulación; código en [`site/`](site/)) · **Panel local de solo lectura:** [`panel/`](panel/README.md)

## Q-Sello fácil: un documento que nadie abre solo

Las dos apps empiezan preguntando «¿Qué quieres hacer?», muestran un paso cada vez, indican cuándo están trabajando y siguen el modo claro u oscuro del equipo.

Guardas un texto o un archivo y hacen falta **2 de 3 personas** para abrirlo. En macOS, doble clic en [`examples/QSello.command`](examples/QSello.command); la primera vez se prepara solo (hace falta [Python 3.13 o más nuevo](https://www.python.org/downloads/) e internet). En Linux, `bash examples/QSello.command`. Se usa desde el navegador, sin órdenes.

Para que no se pierda con el tiempo, cada persona puede **comprobar su contraseña sin abrir el documento** (la página avisa de quién lleva más de 6 meses sin hacerlo) y se puede **descargar una copia** de la caja y recuperarla en otro ordenador. Quien tenga la copia puede intentar adivinar las contraseñas: hay que cuidarla como al documento.

**Cada persona en su ordenador** (la pantalla pregunta «¿Qué quieres hacer?» y enseña solo ese paso): [`examples/QSelloDistancia.command`](examples/QSelloDistancia.command) (o `python examples/qsello_distancia.py`). Cada una crea su clave en su equipo y solo se envían archivos: tarjeta, caja, petición y permiso. Para fiarse de una tarjeta o una caja hay que **escribir el código que la otra persona lee por teléfono o en persona** (o, si no pueden hablar, una frase que la pareja acordó de antes y que nunca viaja); un permiso dado no se puede retirar. Para que no se pierda con los años: copia de tus llaves (y recuperación en otro ordenador), aviso firmado «sigo aquí» y cambio de personas con el permiso de otra, sin escribir el documento en claro (la caja antigua sigue abriéndose si 2 de las personas antiguas la conservan). Para enviárselo a alguien, doble clic en [`examples/EnviarQSello.command`](examples/EnviarQSello.command): deja en el Escritorio un zip pequeño que la otra persona descomprime y abre con doble clic. macOS pedirá permiso la primera vez porque no está firmado.

**Modo práctica (app fácil):** las tres personas usan el mismo ordenador y no hay revisión externa. No guardes secretos reales. Para probarlo con gente: [`docs/PRUEBA_CON_PERSONAS.md`](docs/PRUEBA_CON_PERSONAS.md).

## Pruébalo en 2 minutos

Necesitas Python ≥ 3.13 y, para el último paso, OpenSSL ≥ 3.5 (en macOS: `brew install openssl@3`).

```bash
git clone https://github.com/daralaz77/q-crypto-evolve && cd q-crypto-evolve
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.hashes.txt
.venv/bin/python examples/quickstart.py
```

Levanta un KME ETSI GS QKD 014 **emulado** (simulación, no hay QKD real), una SAE le pide una clave por HTTPS con TLS mutuo, la SAE par la recoge por su `key_ID`, y esa clave abre una conexión **TLS 1.3 estándar** con el grupo híbrido `X25519MLKEM768`. Así se ve la salida real: [`examples/SALIDA_ESPERADA.txt`](examples/SALIDA_ESPERADA.txt). Si no tienes OpenSSL ≥ 3.5, el script lo dice y se detiene en el paso 2 sin fingir.


## Un KME de pruebas para tu cliente ETSI 014: `qce-kme`

El emulador también se puede usar solo, como herramienta para probar clientes ETSI GS QKD 014 (por ejemplo, la sonda `qkdsec doctor`) sin un KME real. **Es una simulación:** las claves salen de `os.urandom`.

```bash
pip install git+https://github.com/daralaz77/q-crypto-evolve   # o:  pip install .  desde el clon
qce-kme --port 8443 --dir ./kme-lab                            # crea la PKI y levanta el KME con TLS 1.3 mutuo
```

Imprime la CA, un certificado por SAE (maestra y esclava) y un ejemplo de `curl`. Implementa las formas `GET` y `POST` de `status`, `enc_keys` y `dec_keys`, los mensajes de error del estándar (400, 401, 503), y que solo la SAE esclava pueda recoger la clave, una sola vez. Un recorrido real con `curl`: [`examples/KME_CURL_SALIDA.txt`](examples/KME_CURL_SALIDA.txt) (script: [`examples/probar_con_curl.sh`](examples/probar_con_curl.sh)). Contraste con una herramienta independiente: [docs/ETSI014_ADAPTER.md](docs/ETSI014_ADAPTER.md).

**Límites:** sin KME real probado, solo 1 clave por petición en el cliente, sin extensiones de fabricante. Está en `qce_kme.py`, fuera del código revisado (`qce/`).

## Sobre poscuántico con quórum: `qce-sello`

Sella archivos que solo se abren con un quórum de custodios y, opcionalmente, un candado simétrico que resiste aunque se rompa la criptografía de clave pública. Permite rotar la política, retirar archivos, ocultar a los participantes (modo discreto) y tiene un modelo simbólico en Tamarin. **Prototipo de laboratorio, sin revisión externa.** Ceremonia y límites: [`docs/SEALED_ENVELOPE.md`](docs/SEALED_ENVELOPE.md); formato: [`docs/SEALED_ENVELOPE_SPEC.md`](docs/SEALED_ENVELOPE_SPEC.md).

```bash
.venv/bin/python -m qce.sealed --help
```

## Caso de estudio

[**Qué encuentra una herramienta independiente en código escrito por una IA bajo puertas de verificación**](docs/CASO_DE_ESTUDIO.md): 33 incidentes, 612 pruebas, 389 mutantes y dos defectos reales que solo halló un tercero (`qkdsec`). Incluye lo que NO demuestra. *(Cifras del informe, fechadas en octubre de 2026; el estado actual, 936 pruebas y 469 mutantes, está en `benchmarks/gates_latest.json`.)*

## Comandos del laboratorio

```bash
cd ~/Claude/q-crypto-evolve
.venv/bin/python -m qce test      # batería completa (1724 pruebas; ≈2 min en local, necesita abrir puertos en 127.0.0.1)
.venv/bin/python -m qce scan      # malos usos, secretos, dependencias (pip-audit, con red)
.venv/bin/python -m qce mutate    # ¿las pruebas detectan controles de seguridad rotos?
.venv/bin/python -m qce gates     # G1–G6 completas → estado (REVIEW_REQUIRED/VERIFIED/…)
.venv/bin/python -m qce gates --fast   # sin mutación ni dependencias: NUNCA promocionable
.venv/bin/python -m qce demo      # fallo → incidente → reparación → regresión → bloqueo → reversión
.venv/bin/python -m qce release   # snapshot verificable (no lo marca estable)
.venv/bin/python -m qce bench     # rendimiento (no es argumento de seguridad)
```

| Carpeta | Contenido |
|---|---|
| `qce/core` | política y registro de suites, codificación estricta, cadena de hashes, errores |
| `qce/pqc` | KEM híbrido X25519+ML-KEM-768, firma híbrida Ed25519+ML-DSA-65 |
| `qce/symmetric` | AEAD con nonce por contador, ventana anti-repetición, HKDF |
| `qce/key_management` | ciclo de vida, envelope, vault cifrado con anti-restauración |
| `qce/protocols` | handshake `QCE1` (no revisado) y capa de registros |
| `qce/qkd/etsi014.py` | adaptador de ETSI GS QKD 014 (KME) + emulador (simulación): `docs/ETSI014_ADAPTER.md` |
| `qce/transport/hsm_tls.py` | servidor TLS 1.3 híbrido con la clave privada en un HSM/token PKCS#11 (probado con SoftHSM): `docs/HSM.md` |
| `qce/sealed/` | sobre con quórum, candado simétrico, guardián y custodios con diario (`docs/SEALED_ENVELOPE.md`) |
| `qce/core/openssl_ffi.py` | carga de OpenSSL ≥ 3.5 por `ctypes` (PSK, HSM y SLH-DSA la comparten) |
| `qce/evolve/mutants/` | los 860 mutantes como datos, un módulo por familia |
| `qce/security/approvals.py` | declaraciones firmadas de implementador, revisor y aprobador (G5/G6) |
| `qce/evolve/ceremony.py` | ceremonia de firma humana G5/G6 (`python -m qce identity new|register`, `python -m qce sign`): `review/GUIA_PARA_ENVIAR.md` §5 |
| `qce/evolve/supply_chain.py` | hashes de dependencias + SBOM CycloneDX (`python -m qce supply-chain`): `docs/SUPPLY_CHAIN.md` |
| `qce/pqc/slhdsa.py` | SLH-DSA-SHA2-128s por el `libcrypto` del sistema: `docs/SLHDSA.md` |
| `qce/transport` | **transporte recomendado**: TLS 1.3 con X25519MLKEM768 obligatorio, atestación y falla cerrado (`python -m qce tls-check`); `custody.py` guarda la clave del servidor en el KeyStore; `tls13_psk.py` = **ruta QKD recomendada**: TLS 1.3 estándar con PSK externa derivada de la clave QKD y X25519MLKEM768 (`docs/TLS13_PSK_TRANSPORT.md`; puente ctypes NO REVISADO); `qkd_layer.py` = capa interna con clave QKD sobre TLS (QIL1, **NO REVISADA**, `docs/QKD_LAYER_SPEC.md`) |
| `qce/qkd` | contrato de adaptador, registro de dispositivos, simulador, broker de claves |
| `qce/security` | escáner de secretos, malos usos (AST), auditoría de dependencias |
| `qce/evolve` | mutación, puertas, máquina de estados, firmas de revisión/aprobación, demo |
| `qce/recovery` | manifiestos, snapshots, reversión que no toca claves ni evidencia |
| `learning/` | `incidents.jsonl`, `tasks.jsonl`, `version_history.jsonl` (cadenas de hashes) |
| `decisions/`, `THREAT_MODEL.md`, `LIMITATIONS.md` | decisiones, amenazas ↔ pruebas, límites |
| `benchmarks/` | resultados reproducibles (`gates_latest.json`, `demo_latest.json`, `bench_latest.json`) |
