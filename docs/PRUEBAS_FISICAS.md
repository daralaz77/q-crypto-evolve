# Pruebas físicas: protocolo para un laboratorio externo

**Estado: PROTOCOLO. Nada de esto se ejecutó.** No tenemos hardware de inyección de fallos ni de medida de consumo. Este documento existe para que un laboratorio o grupo de investigación pueda aceptar el trabajo sin tener que preguntarnos nada.

## Qué se pide
Dos familias de ataques sobre una implementación concreta (indicar cuál: ver «Objetivo»):

1. **Fallos inducidos** (voltaje, reloj, láser, electromagnético) durante: (a) la firma híbrida Ed25519+ML-DSA, (b) la desencapsulación híbrida X25519+ML-KEM. Pregunta: ¿alguna firma o secreto salido de una ejecución con fallo permite recuperar la clave, o una firma defectuosa llega a aceptarse?
2. **Canales laterales** (consumo, emisión electromagnética, tiempo): ¿hay dependencia de los datos secretos en las mismas operaciones?

## Objetivo (a decidir con el laboratorio)
Este proyecto es Python sobre OpenSSL: medir el intérprete no dice nada útil de la criptografía. Opciones realistas:
- **A.** La biblioteca nativa que usa por debajo (OpenSSL / `mlkem-native` / `mldsa-native`, ya en `conformance/`) compilada para un microcontrolador de prueba (por ejemplo, una placa con núcleo ARM de uso habitual en bancos de ataque). Recomendada: es lo que un laboratorio sabe medir.
- **B.** El proceso completo en un ordenador de sobremesa (solo canales laterales de tiempo/consumo con equipo de laboratorio; poco informativo para fallos).

## Qué entregamos
- `tools/fault_harness.py` (daño por software: sirve de **línea base** para comparar y de lista de casos).
- `tools/timing_check.py` (tiempo, estilo dudect) con su canario.
- Vectores de prueba (`tests/vectors/`) y semillas fijas para reproducir.

## Qué pedimos que devuelvan
1. Descripción del equipo y la configuración (sin lo cual el resultado no es reproducible).
2. Por cada ataque: número de intentos, cuántos produjeron una salida distinta de la correcta, y si algún caso permitió recuperar o debilitar la clave.
3. Casos de fallo **sin recuperación de clave** también: aceptación de firmas defectuosas, secretos inconsistentes, bloqueos.
4. Permiso (o no) para publicar el informe, con crédito.

## Contramedidas que se pueden evaluar con ese resultado
Verificar la firma después de generarla (doble cómputo) y comparar; aleatorizar o ocultar operaciones con secretos; para la desencapsulación, comprobar que el texto re-cifrado coincide (ya lo exige FIPS 203 en ML-KEM). Solo se decide cuál aplicar **después** de ver datos reales.

## Lo que NO afirmamos
- Que la implementación resista fallos físicos. No se probó.
- Que `fault_harness.py` sustituya a un laboratorio: voltea bits en datos, no altera la ejecución de la CPU.
- Fuentes de ataques recientes (ePrint 2026/2069, 2567, 1188, 1418): **no verificadas** (el sitio devolvió 403 al leerlas); léanse en origen antes de basarse en ellas.
