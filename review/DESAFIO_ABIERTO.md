# Desafío abierto: «rompe esto en 2 horas»

Este es un texto para **publicar o enviar**; lo envía una persona (ver `GUIA_PARA_ENVIAR.md`). No se ha enviado a nadie.

## En una frase
Un laboratorio de criptografía poscuántica escrito por una IA, nunca revisado por una persona experta. Queremos que alguien **encuentre lo que está mal**, y lo reconocemos en público.

## Por qué vale la pena tu tiempo
- Las preguntas ya están escritas y acotadas (`PREGUNTAS_ABIERTAS.md`); no tienes que descubrir qué mirar.
- El paquete se reconstruye y se verifica con un hash (`REPRODUCCION.md`): lo que miras es lo que se probó.
- Una herramienta independiente (`qkdsec`) ya encontró dos defectos reales en una versión anterior y salieron en un informe publicado (`docs/CASO_DE_ESTUDIO.md`): lo que encuentres se cuenta, con tu nombre si quieres.
- Plazo de divulgación coordinada de 90 días (`SECURITY.md`).

## Tres tamaños, tres perfiles (no hace falta uno solo)
| Perfil | Qué mirar | Tiempo |
|---|---|---|
| Protocolos / verificación formal | Combinador y firma de QCE1; ligadura `tls-unique`; modelos Tamarin | ~2 h |
| OpenSSL / FFI / memoria | Puente `ctypes` del transporte TLS 1.3 con PSK | ~1 día |
| Quien opere QKD | Perfil ETSI 014 del KME y del cliente | ~2 h |

## Qué proponemos a cambio (la persona dueña confirma estos compromisos antes de enviar)
- [Responder en 7 días] y corregir o explicar cada hallazgo.
- Publicar el informe (con tu permiso) y acreditarte en `CITATION.cff` y en el README.
- No pedirte que firmes nada que no quieras: la firma G5 es opcional y solo cuenta si la haces tú.

## Qué NO pedimos
- Que declares el sistema seguro. Pedimos que lo ataques y digas lo que encuentres, incluido «no encontré nada en estas horas».

## Mensaje corto para invitar (editar entre corchetes)
> Hola [nombre]: tengo un laboratorio de criptografía poscuántica (ML-KEM/ML-DSA híbridos, un apretón de manos propio y un puente TLS 1.3 con PSK) escrito íntegramente por una IA, sin revisión humana experta. ¿Podrías dedicarle [2 horas] a buscar lo que esté mal? Hay preguntas concretas, un paquete reproducible y crédito público para quien encuentre algo. [enlace al paquete + SHA-256 por otro canal]. Contacto para avisos graves: [CONTACTO].

## Dónde publicarlo (a elegir por la persona dueña)
Listas y foros de criptografía poscuántica y de protocolos, grupos universitarios de criptografía aplicada, comunidades de OpenSSL. Revisar en cada sitio sus reglas de publicación antes de enviar.
