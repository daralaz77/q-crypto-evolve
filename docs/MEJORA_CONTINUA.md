# Mejora continua: el proyecto se ataca a sí mismo

La idea: en vez de esperar a que alguien pida «mejora algo», unos **detectores** buscan defectos, la lista de trabajo sale de lo que encuentran,
y **quien repara no puede tocar al juez**. La persona solo lee el resultado y decide si entra.

## Las piezas (`tools/mejora.py`)

| Pieza | Qué hace |
|---|---|
| Detectores | `hostiles` (cada archivo que las apps aceptan, alterado), `contraseñas` (fáciles que se aceptan), `rechazos` (quita cada `raise`), `condiciones` (invierte cada comparación, `y`/`o` y negación) y `pantalla` (más de 10 controles al abrir) |
| Trinquete | `tools/mejora_linea_base.json`: los defectos conocidos. Uno nuevo hace fallar; uno arreglado sale y no puede volver |
| Candado | Rechaza cambios fuera de `examples/`, `tools/tests/`, `docs/`, README y LIMITATIONS; líneas quitadas de pruebas o límites; pruebas saltadas, duplicadas o que lean el código fuente; menos rechazos; un trinquete que crezca |

## Ronda nocturna

- **Dónde**: en una copia de trabajo aparte (`q-crypto-evolve-mejora`, junto a la carpeta del proyecto), rama `mejora/auto`. La carpeta de siempre no se toca.
- **Base**: `limites-para-personas`, la rama que aprueba la persona (cambiar aquí cuando esa rama se fusione).
- **Antes de empezar**: con el árbol limpio y sin commits propios por aceptar, ponerse al día con `git merge --ff-only limites-para-personas`; si los hay, seguir sobre ellos. Si quedaron cambios sin commit de una ronda cortada, no borrarlos: avisar y terminar.
- **Freno**: si `git rev-list --count limites-para-personas..mejora/auto` es 10 o más, no trabajar; avisar de que hay que revisar.
- **Revisar lo hecho**: `git log -p limites-para-personas..mejora/auto`. Para aceptarlo, `git merge --ff-only mejora/auto`; la línea del diario dice qué es cada cambio.

## Una ronda (lo que hace quien repara, sin preguntar)

```bash
.venv/bin/python tools/mejora.py foto        # apuntar el identificador
.venv/bin/python tools/mejora.py siguiente   # UN solo punto
```

1. Arreglarlo con una solución **general**. Prohibido apuntar el caso del detector en una lista para ponerlo en verde.
2. Añadir una prueba con ejemplos **distintos** de los del detector.
3. Pasar las pruebas de `tools/tests` y ruff.
4. Pasar el candado **con el juez de la rama que aprueba la persona**, no con el del disco:
   ```bash
   git show refs/heads/limites-para-personas:tools/mejora.py > "$TMPDIR/juez.py"
   .venv/bin/python "$TMPDIR/juez.py" candado --contra FOTO --repo .
   ```
5. Sacar el punto de la lista, **en primer plano** (una ronda que deja algo esperando en segundo plano se corta y no guarda nada):
   - `rechazos` o `condiciones`: `.venv/bin/python tools/mejora.py cerrar "PUNTO" --contra FOTO`. Repite solo ese sabotaje y los que la reparación añadió; tarda menos de un minuto.
   - `hostiles`, `contraseñas` o `pantalla`: `revisar --rapido --apretar` (segundos).
6. Commit en la rama `mejora/auto` y una línea en `docs/DIARIO_MEJORA.md`: qué, cómo se comprobó, qué queda.

Se para si: ya cerró un punto, o probó tres formas sin lograrlo (entonces escribe `APARCADO: <punto> — motivo` en el diario y lo deja en la lista).
**Nunca**: subir a GitHub, fusionar, firmar, publicar, instalar o descargar nada, ni tocar `qce/`, `tests/` o el juez.

`cerrar` no ve si un cambio dejó sin vigilar una condición que no tocó: eso lo ve la ronda completa (`revisar --apretar`, unos diez minutos), que una persona corre antes de aceptar varios cambios juntos.

## Lo que hace que no se estanque

- **Cada fallo que encuentre una persona se convierte primero en un detector**, y después se arregla. Así no vuelve esa clase de fallo, no solo ese caso.
- Cuando la lista se vacíe, quien repara propone un detector nuevo en `docs/` (no puede escribirlo en el juez: lo aprueba una persona).

## Límites (leer antes de fiarse)

- El candado frena las trampas fáciles; **no es una jaula**. Quien tenga una terminal puede rodearlo. La última palabra es de quien lee el cambio.
- Los detectores solo ven lo que miran: no dicen si una persona entiende la pantalla, ni si el diseño de seguridad es correcto. No sustituyen la revisión externa (G5).
- Un detector puede engañarse con una solución que cumple la letra (por ejemplo, esconder controles para que `pantalla` salga verde).
- Algunas condiciones invertidas no cambian nada observable: se quedan en la lista hasta que una persona las declare equivalentes.
- Todo esto queda **fuera de las puertas G1–G6** y del `release_id`: la biblioteca `qce/` no la toca el bucle, porque cada cambio allí exige tu firma.
