# Ruta de certificación y publicación, por escalones

**Estado: PLAN.** Complementa `docs/FIPS_140_3.md` (análisis detallado, fechado 2026-10-20). Etiquetas: **[V]** leído en la fuente el 2026-12-21 (lectura por subagente, SOPORTADO); **[N]** no verificado.

## Hechos recién comprobados
- OpenSSL publica el certificado FIPS 140-3 **#5586, módulo 3.5.9, activo hasta 2031-11-12**, además del #4985 (3.1.2). [V]
- **No** pude confirmar que #5586 incluya ML-KEM o ML-DSA: la página de OpenSSL no lo dice. [V] que no lo dice; [N] qué cubre. Esto corrige a `docs/FIPS_140_3.md`, que hablaba de «3.5.8 en revisión».
- La lista del CMVP en proceso (actualizada el 2026-12-21) muestra varios módulos de otros fabricantes basados en OpenSSL, sin una entrada propia de OpenSSL visible en lo que se pudo leer (7 filas no se mostraron). [V]

## Escalones (de barato a caro)
| # | Escalón | Qué demuestra | Quién | Estado |
|---|---|---|---|---|
| E0 | SBOM, CBOM, hashes fijados, ancla externa firmada, CI | Cadena de suministro trazable | ya hecho | HECHO |
| E1 | **Release v1.3** (incluye Q-Sello y la corrección de errores tipados) | Que lo publicado es lo revisado | persona dueña | PENDIENTE (decisión suya; crea un registro Zenodo) |
| E2 | **Leer el certificado #5586 en el CMVP** y anotar qué algoritmos aprobados incluye | Si se puede apoyar el transporte en un módulo validado | cualquiera | PENDIENTE (5 minutos de lectura) |
| E3 | Si #5586 incluye ML-KEM: probar que el puente TLS usa **ese** módulo en modo aprobado | Camino a «usa un módulo validado» (no a «está certificado») | desarrollo + equipo con ese proveedor | PENDIENTE |
| E4 | Revisión independiente (G5) y publicación del informe | Confianza externa | tercero | PENDIENTE, al final |
| E5 | Certificación del propio módulo (CMVP/CC) | Validación formal | laboratorio acreditado | FUERA DE ALCANCE sin financiación |

## Reglas para no exagerar
- «Usa un módulo validado» **no** es «está certificado»: QCE1 y QIL1 son protocolos propios y ningún módulo los ampara.
- X25519 y ChaCha20-Poly1305 no son aprobados en modo FIPS (ver `docs/FIPS_140_3.md` §3): un perfil FIPS tendría que apagarlos.
- Antes de cualquier frase de marketing, `python tools/standards_watch.py --check` debe salir en 0.

## Antes del release v1.3 (lista para la persona dueña)
1. Todas las puertas G1–G4 en verde sobre el `release_id` final y firma G6 con la secuencia siguiente.
2. Actualizar README (cifras de pruebas y mutantes salen de `benchmarks/gates_latest.json`) y `docs/NOTAS_DEL_RELEASE_1_3.md`.
3. Tras publicar, añadir el DOI nuevo a `CITATION.cff` y README.
