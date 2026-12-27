# Prueba de Q-Sello con 3 personas

**Qué queremos saber:** si tres personas sin conocimientos técnicos pueden guardar un documento y abrirlo entre dos, **sin ayuda y en menos de 10 minutos**. No se las pone a prueba a ellas, sino a la app.

## Antes (quien organiza)
1. En el ordenador donde se hará la prueba, abre `examples/QSello.command` con doble clic (macOS). Se abre una página en el navegador. Si macOS lo bloquea, clic derecho → Abrir.
2. Reúne a 3 personas que no hayan visto la app. Avísales: **no usar secretos ni contraseñas reales**.
3. Ten un reloj y esta hoja. No anotes contraseñas ni datos personales; llámalas persona 1, 2 y 3.

## Lo que se les dice (y nada más)
> «Entre los tres van a guardar un mensaje que ninguno pueda abrir solo. Después intenten abrirlo, primero uno solo y luego dos. Todo está en la pantalla. Piensen en voz alta.»

## Qué anotar
| | Sí / No | Dónde dudaron o qué preguntaron |
|---|---|---|
| Entendieron para qué sirve antes de empezar | | |
| Guardaron el documento sin ayuda | | |
| Entendieron por qué una persona sola no pudo | | |
| Lo abrieron entre dos sin ayuda | | |
| Tiempo total (minutos) | | |

Si hay que ayudar, ayuda, y anota el momento exacto: eso es lo que hay que arreglar.

## Tres preguntas al final
1. ¿Para qué usarías esto?
2. ¿Qué te daría miedo?
3. Si una de las tres personas olvida su contraseña, ¿qué crees que pasa? *(Respuesta correcta: las otras dos todavía pueden abrir. Si fallan dos, se pierde para siempre.)*

## Criterio de éxito
«Guardaron» y «Lo abrieron» en **Sí**, en menos de 10 minutos. Si no, se arregla lo anotado y se repite con personas nuevas.

## Lo que esta prueba NO demuestra
- Que sea seguro para secretos reales: todo ocurre en un solo ordenador y no hay revisión externa.
- Que funcione con cada persona en su propio ordenador. Para eso está `examples/qsello_distancia.py` (probada por la IA con dos equipos simulados en una sola máquina, no con personas); es la segunda prueba si esta sale bien.
- Que alguien pagaría por ello.
