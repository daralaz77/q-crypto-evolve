# Q-Sello a distancia: hipótesis puestas a prueba (2026-12-27)

Cada hipótesis se midió antes de cambiar nada y se volvió a medir después. Son experimentos en un solo Mac, con personas simuladas.

| # | Hipótesis | Antes | Cambio | Después |
|---|---|---|---|---|
| 1 | Un archivo manipulado que envíe otra persona rompe la app | **No se confirmó:** 3 325 archivos alterados, 0 sin mensaje claro | ninguno | 3 500 (con el aviso de sustitución), 0 |
| 2 | Un corte a media operación deja algo inservible | **Confirmada:** 3 casos (pedir abrir, cambiar personas, quitar caja) | llave de un solo uso al final, quitado de golpe, botón para volver a descargar la caja | 60 puntos de corte, 0 estados rotos |
| 3 | Se aceptan contraseñas que se adivinan enseguida | **Confirmada:** 12 de 12 aceptadas | se rechaza lo obvio | 0 de 12; las 5 buenas siguen entrando |
| 4 | La casilla «he comparado» no frena una tarjeta suplantada | **Confirmada:** la app la aceptaba sin prueba alguna | hay que escribir el código que lee cada persona, y el de la caja al añadirla | rechazada |
| 5 | Los demás no se enteran de que una caja fue sustituida | **Confirmada** | la caja nueva lleva un aviso firmado | la antigua aparece marcada |

En la hipótesis 2, «estado roto» es una caja dañada que no se puede quitar, un error sin explicación o una operación que no se puede repetir ni recuperar. Si el cambio de personas ya se había completado antes del corte, cuenta como bien siempre que la caja nueva se pueda volver a descargar.

## Alternativa al código: frase acordada por pareja

Problema: un código que llega por el mismo chat que el archivo no prueba nada. Ningún método reconoce a alguien usando solo un canal que un impostor controla: hace falta algo compartido de antes. La frase acordada usa algo que ya pueden tener, sin necesitar una llamada en el momento del envío.

La tarjeta y la caja llevan un sello (scrypt + HMAC); la frase no viaja ni se guarda. Probado con quien controla el chat: cambiar la tarjeta, quitar el sello, reutilizar el sello de la persona verdadera, cambiar la caja y usar la frase de otra pareja se rechazan. Una persona guardiana tampoco puede hacerse pasar por otra, y la app no admite la misma frase para dos personas.

No se hizo: un intercambio interactivo (PAKE) resistiría frases débiles, pero exige varias idas y vueltas y un protocolo que la biblioteca usada aquí no trae.

## Lo que estos resultados NO dicen

- **Contraseñas:** otras 5 contraseñas fáciles (`futbolclubbarcelona`, `teamomuchomiamor`, `carlosandres1985`, `me llamo ana y vivo`, `Venezuela2026`) **siguen entrando**. Las listas las escribió quien hizo las reglas: no miden contraseñas reales.
- **Códigos:** si el código llega por el mismo camino que el archivo (el mismo chat), no protege de nada. Y nadie ha medido si las personas aguantan escribir 16 caracteres.
- **Aviso de sustitución:** lo firma una sola persona de la caja antigua, así que solo informa; la caja antigua sigue funcionando.
- **Archivos alterados:** son cambios al azar, no un atacante que estudie el formato.

Las pruebas permanentes de 2 a 5 están en `tools/tests/test_qsello_distancia.py`. El experimento de archivos alterados fue de una sola vez y no se guardó en el repositorio.
