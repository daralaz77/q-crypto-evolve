# Plan para ser competitivos (2026-12-21)

Cinco carencias, una propuesta creativa para cada una, y qué se hizo ya. Orden de trabajo: lo que no depende de terceros primero; la revisión independiente (G5) **al final**, porque es lo que se envía cuando todo lo demás está listo.

Etiquetas: **HECHO** (existe y se probó aquí) · **PREPARADO** (listo para que una persona lo use) · **NECESITA A ALGUIEN** (no lo puede hacer una IA sola).

---

## 2. Usuarios y uso real — «un primer caso que se entienda en 5 minutos»
**Problema.** Un laboratorio sin nadie usándolo no se puede juzgar. Hoy cuesta entender para qué sirve.

**Propuesta creativa.** Elegir **un** caso humano y contarlo bien: *«un documento que nadie abre solo»* (instrucciones de recuperación, un testamento digital, una clave maestra). Ana lo sella; hacen falta 2 de 3 custodios y la petición firmada de Gil. Se ve en una pantalla, sin saber criptografía.

| Paso | Estado |
|---|---|
| Guion que corre de punta a punta y comprueba que **un solo custodio no abre** y dos sí: `examples/sello_en_5_minutos.sh` | **HECHO** (ejecutado: rechaza con uno, abre con dos, el archivo abierto es idéntico) |
| Publicar el paquete en un índice público (`pip install`) | **NECESITA A ALGUIEN** (publicar es decisión de la persona dueña) |
| Probar el caso con 3 personas reales no técnicas y anotar dónde se atascan | **NECESITA A ALGUIEN** |
| Criterio de éxito | Una persona ajena lo ejecuta sin ayuda en menos de 10 minutos |

## 3. Estándares todavía en camino — «un vigía con fecha»
**Problema.** NIST aún no cierra algunas piezas, y cualquier afirmación de estado se queda vieja sin avisar.

**Propuesta creativa.** Un **vigía** que no adivina: un registro con la fecha en que una persona (o IA) leyó la fuente primaria, y una orden que **grita** cuando una fila lleva más de 60 días sin verificarse o nunca se verificó. Es la versión barata de «estar al día».

| Paso | Estado |
|---|---|
| `tools/standards_watch.py` + `tools/standards.json` + 4 pruebas | **HECHO** |
| Primera pasada: FN-DSA y HQC siguen «FIPS coming soon» (NIST, actualizado 2026-12-14); OpenSSL tiene el certificado FIPS 140-3 **#5586 (3.5.9)** activo hasta 2031 | **HECHO** (lectura por subagente de las páginas oficiales: SOPORTADO, no verificado a mano) |
| Hallazgo | `docs/FIPS_140_3.md` decía «3.5.8 en revisión»; ya hay certificado 3.5.9. **Falta leer el certificado #5586 en el CMVP para saber si incluye ML-KEM**: no se pudo confirmar |
| Hábito | Ejecutar `python tools/standards_watch.py --check` una vez al mes |

## 4. Pruebas físicas — «prestar el banco, no comprar el laboratorio»
**Problema.** No hemos probado ataques con fallos eléctricos ni midiendo consumo. Eso exige hardware que no tenemos.

**Propuesta creativa.** Dividirlo en dos: lo que **sí** se puede hacer sin hardware (daño de datos por software) y un **protocolo listo** para ofrecérselo a un laboratorio universitario o a un grupo de investigación, que ponen el equipo y reciben un banco ya armado y un caso de estudio para publicar.

| Paso | Estado |
|---|---|
| `tools/fault_harness.py`: voltea bits en texto cifrado, firma, mensaje, contexto, clave pública y semilla; exige rechazo con error tipado o secreto distinto; trae un canario que debe detectarse | **HECHO** (ejecutado con 3 semillas, nivel estándar y alto: 0 daños aceptados) |
| Protocolo para un laboratorio: qué medir y qué entregar (`docs/PRUEBAS_FISICAS.md`) | **PREPARADO** |
| Hacer las pruebas con equipo real | **NECESITA A ALGUIEN** |
| Aviso | El banco por software **no** prueba resistencia a fallos físicos; el propio script lo dice |

## 5. Certificación y versión publicada — «escalones, no salto»
**Problema.** Sin certificaciones y con la v1.2 sin Q-Sello, las empresas grandes no lo adoptan.

**Propuesta creativa.** Subir por **escalones baratos primero**, cada uno con prueba verificable, en vez de apuntar a la certificación cara de golpe. Detalle en `docs/RUTA_CERTIFICACION.md`.

| Escalón | Estado |
|---|---|
| E0. Ya tenemos: SBOM, CBOM, hashes fijados, ancla externa firmada con Sigstore, 5 flujos de CI | **HECHO** |
| E1. Release v1.3 con Q-Sello y esta corrección | **NECESITA A ALGUIEN** (publicar crea un registro Zenodo; es decisión de la persona dueña) |
| E2. Usar un módulo ya validado donde se pueda | Depende de leer el certificado #5586 (ver punto 3) |
| E3. Certificación formal (CMVP) | Fuera de alcance de un laboratorio sin financiación |

## 1. Revisión independiente (G5) — **al final** — «el desafío abierto»
**Problema.** Hoy el sistema solo se audita a sí mismo.

**Propuesta creativa.** Convertir la petición de revisión en un **desafío público** que a un investigador le dé ganas de aceptar: *«rompe esto en 2 horas»*, con las preguntas concretas ya escritas, una vía de reporte con plazo de 90 días y **crédito público** a quien encuentre algo (un fallo hallado ya produjo un informe publicado). Pedir **tres revisiones cortas de perfiles distintos** (protocolos, OpenSSL/FFI, quien opere QKD) en vez de una auditoría larga.

| Paso | Estado |
|---|---|
| Paquete reproducible, guía y preguntas abiertas: ya existen en `review/` | **HECHO** |
| Texto del desafío y plantilla de invitación: `review/DESAFIO_ABIERTO.md` | **PREPARADO** |
| Rellenar el contacto, reconstruir el paquete sobre el commit final y enviarlo | **NECESITA A ALGUIEN** |
| Firma del revisor (G5) | **NECESITA A ALGUIEN** (no la puede hacer una IA) |

---

## Qué hay de verdad al final de esta pasada
- Nada de esto cambia el código revisado (`qce/`, `tests/`): el `release_id` no se mueve y la firma G6 sigue valiendo.
- Lo único verificable que se añadió son tres herramientas con prueba o ejecución observada. Lo demás son documentos y protocolos; sirven cuando una persona los use.
- Competitivo = confianza externa. Esta pasada deja el terreno preparado; no la sustituye.
