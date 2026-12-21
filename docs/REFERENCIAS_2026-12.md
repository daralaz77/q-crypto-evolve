# Revisión bibliográfica (2026-12-11): qué dice la literatura y qué cambia en Q-Crypto Evolve

Complementa `docs/REFERENCIAS_2026-11.md`, `docs/RUTAS_NUEVAS.md` y `docs/COMPARATIVA_PQC.md`. No se copia texto de las fuentes: cada fila resume y dice qué se comprobó contra el repositorio.

## Método y límites

- Etiquetas: **VERIFICADO** = leído en la fuente primaria (PDF/HTML del editor) y contrastado con el código; **SOPORTADO** = varias fuentes secundarias coherentes; **NO VERIFICADO** = el acceso falló o solo hay un resumen.
- Los PDF de NIST IR 8547 y NIST SP 800-227 se descargaron y se convirtieron a texto con `pdftotext`; los hallazgos de abajo salen de ese texto, no de resúmenes de un modelo.
- Esta revisión no ejecutó nada contra hardware ni contra otras implementaciones; no sustituye la revisión independiente (G5).

## 1. Estándares y calendario

| Tema | Hallazgo | Estado | Efecto en el proyecto |
|---|---|---|---|
| NIST IR 8547 (final, octubre 2026; aprobado por el comité editorial el 2026-10-21) | RSA, ECDSA, EdDSA, DH/MQV y el establecimiento de claves con RSA: **obsoletos después de 2030, no permitidos después de 2035**. Recomienda ML-KEM-768 como parámetro por defecto. Para los sistemas más sensibles del gobierno de EE. UU., la fecha es 2030-12-31 en establecimiento de claves y 2031-12-31 en firmas | **VERIFICADO** (PDF primario) | Cierra la fila «Parcial» de `REFERENCIAS_2026-11.md`. Nuestro nivel por defecto (ML-KEM-768 / ML-DSA-65) coincide con la recomendación. X25519 y Ed25519 quedan, según este calendario, como componentes de transición |
| IR 8547 sobre híbridos | Cada aplicación decide si asume el coste y la complejidad de un híbrido; NIST acepta en validación FIPS 140 un híbrido si al menos una entrada viene de un esquema aprobado, aunque la otra no lo esté; los híbridos se esperan **temporales** | **VERIFICADO** | Coherente con `docs/FIPS_140_3.md`: el híbrido no impide una validación futura del módulo, pero nuestros protocolos propios siguen fuera de alcance |
| NIST SP 800-227 (final, septiembre 2025) §4.6.2 | Un combinador «aprobado» es una derivación de SP 800-56C con ambos secretos como entrada. NIST **desaconseja** el combinador simple `KDF(K1,K2)`: no preserva la seguridad IND-CCA aunque el KDF sea bueno; recomienda incluir textos cifrados, claves de encapsulación y un separador de dominio (expresión 15) | **VERIFICADO** | Ver §2: nuestro combinador ya tiene esa forma |
| SP 800-227 §4.4 | La confirmación de clave **debería** usarse con un KEM | **VERIFICADO** | QCE1 ya confirma la clave en los dos sentidos (`qce/protocols/session.py`, MAC de cliente y de servidor) |
| SP 800-227 (comprobación de entradas) | Las entradas de KeyGen/Encaps/Decaps deben comprobarse como indica el FIPS del KEM; aceptar entradas inválidas puede tener consecuencias serias | **VERIFICADO** | Hallazgo H1 de abajo |
| FIPS 206 (FN-DSA) y FIPS 207 (HQC) | Sin norma final en las fuentes consultadas; IR 8547 dice que el FIPS de HQC «está en desarrollo» | SOPORTADO + VERIFICADO (HQC) | Sin cambios: agilidad en la política, no implementar |
| X-Wing, borrador -11 (septiembre 2026) | Sigue siendo borrador individual, **no RFC**. Incluye 3 vectores de prueba (el título del apéndice aún dice TODO). Combinador: SHA3-256 sobre `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ etiqueta` | **VERIFICADO** | Los 3 secretos del borrador están en `tests/vectors/xwing_draft11.json`: nada que actualizar |
| CFRG `draft-irtf-cfrg-hybrid-kems-12` (julio 2026, informativo) | Define combinadores «universales» (el KDF recibe ambos secretos, ambos textos cifrados, ambas claves y una etiqueta) y variantes más baratas que exigen la propiedad C2PRI del KEM poscuántico; exige entradas de longitud fija y etiquetas sin prefijo común | SOPORTADO (se leyó verbatim solo la primera mitad) | Ver §2 |

## 2. Nuestro combinador frente a lo que piden NIST y el CFRG

`qce/pqc/hybrid.py::_combine` calcula `HKDF-SHA256(ikm = ss_ML-KEM ‖ ss_X25519, info = etiqueta ‖ ct_híbrido ‖ pk_híbrida)`.

| Requisito de la literatura | Nuestro combinador |
|---|---|
| Ambos secretos entran en la extracción (SP 800-227 §4.6.2) | Sí (`ikm` = los dos, 32 + 32 bytes) |
| Incluir textos cifrados y claves de encapsulación de **ambos** componentes (forma «universal» del CFRG; expresión 15 de NIST) | Sí: `ct` y `pk` son los híbridos completos |
| Separador de dominio que identifique la composición y el parámetro | Sí: `QCE1/hybrid-kem/X25519+ML-KEM-768` o `…-1024` |
| Entradas de longitud fija y etiquetas sin prefijo común | Sí: las longitudes son fijas por nivel y ninguna etiqueta es prefijo de la otra |
| KDF de la familia aprobada en SP 800-56C | HKDF-HMAC-SHA256 (derivación en dos pasos aprobada) |

**Conclusión (verificada por lectura, no por prueba formal):** la idea «combinador con prueba formal» de `REFERENCIAS_2026-11.md` (punto 1 de «Ideas que SÍ cambiarían qce/») queda **resuelta en su forma**: el combinador ya sigue el patrón que NIST y el CFRG recomiendan. Lo pendiente no es el diseño sino su **análisis formal con HKDF** (las pruebas citadas modelan el KDF como oráculo aleatorio) y la revisión humana (G5). Difiere de X-Wing a propósito (orden de componentes, SHA3-256, y X-Wing no incluye `ct_M` ni `pk_M`); no se mezclan.

## 3. Ataques de implementación

| Tema | Fuente | Estado | Efecto |
|---|---|---|---|
| Un solo fallo de reloj que salta la comparación del texto cifrado en la desencapsulación (ePrint 2026/2069) | preprint | **NO VERIFICADO** (el sitio rechazó la descarga automática; solo conozco el resumen del buscador) | Los ataques por inyección de fallos exigen acceso físico al dispositivo: están fuera del modelo de amenazas de un laboratorio en Python (`THREAT_MODEL.md`) |
| Fallos en el muestreo por rechazo de ML-DSA y en los factores de la NTT (ePrint 2026/2567, 2026/1188) | preprints | NO VERIFICADO | Igual: dependen de la implementación de OpenSSL y del hardware, no de nuestra composición |
| Herramientas de comprobación de tiempo constante (CT-KAT, ePrint 2026/1418) | preprint | NO VERIFICADO | `tools/timing_check.py` sigue siendo una prueba estadística, no una prueba de tiempo constante |

## 4. Hallazgos aplicados al código

- **H1 (corregido en esta rama; cambia el `release_id`):** `hybrid_encapsulate` dejaba escapar un `ValueError` de la biblioteca ante una clave pública con punto X25519 de orden pequeño o con clave ML-KEM no canónica, mientras que `xwing_encapsulate` y la desencapsulación ya fallaban con errores tipados. Ahora lanza `AuthenticationFailure` / `MalformedMessage`. Alcance real: bajo (la clave del servidor va firmada, así que solo la dispararía un servidor autenticado defectuoso o hostil; la CLI de `qce.sealed` ya capturaba `ValueError`). Prueba de regresión: `tests/test_mutation_gaps.py::test_hybrid_encapsulate_rejects_invalid_public_keys_with_typed_errors`; 3 mutantes nuevos en `qce/evolve/mutants/pqc.py`.

## 5. Qué queda y por qué

1. **Revisión independiente humana (G5):** la única mejora que ninguna lectura de bibliografía sustituye.
2. **Prueba formal del combinador con HKDF** (y no con un oráculo aleatorio): investigación; no se intenta aquí.
3. **FN-DSA (FIPS 206) y HQC (FIPS 207):** esperar a que haya norma final.
4. **Pruebas de fallos y de canales laterales en hardware real:** requieren equipo que no hay.

## Fuentes

- NIST IR 8547 (final): <https://csrc.nist.gov/pubs/ir/8547/final> · PDF <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- NIST SP 800-227: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf>
- X-Wing -11: <https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html>
- CFRG hybrid KEMs -12: <https://www.ietf.org/archive/id/draft-irtf-cfrg-hybrid-kems-12.html>
- ePrint 2026/2069, 2026/2567, 2026/1188, 2026/1418: <https://eprint.iacr.org/> (no leídos en primario)
