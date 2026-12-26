"""Mutantes de recovery (11). Archivos que rompen: qce/recovery/release.py."""
from ._base import Mutant as M

MUTANTS = [
    M("rel-path-check-off", "qce/recovery/release.py", (("if os.path.isabs(rel_path) or rel_path != os.path.normpath(rel_path) or rel_path.startswith(\"..\"):", "if False:"),), "rutas del manifiesto",
      "defensa en profundidad: la comprobación resolve() posterior y el hash del snapshot rechazan las mismas rutas; ninguna variante maliciosa llega a escribir"),
    M("rel-rollback-scope-off", "qce/recovery/release.py", (("if rel.startswith(ROLLBACK_ALLOWED):  # sin symlinks ni '..' (comprobado arriba) el destino real == rel", "if True:  # sin symlinks ni '..' (comprobado arriba) el destino real == rel"),), "la reversión no toca evidencia/umbrales"),
    M("rel-stable-signature-off", "qce/recovery/release.py", (("if not approver or approver not in approvals.valid_statements(root, release_id, \"approver\"):", "if not approver:"),), "STABLE firmado"),
    M("rel-downgrade-off", "qce/recovery/release.py", (("if new_seq <= old_seq:", "if False:"),), "sin downgrade de STABLE"),
    M("rel-downgrade-allows-equal", "qce/recovery/release.py", (("if new_seq <= old_seq:", "if new_seq < old_seq:"),), "la secuencia firmada ha de SUPERAR la del estable"),
    M("rel-unsigned-sequence-accepted", "qce/recovery/release.py", (("    if new_seq is None:\n", "    if False:\n"),), "promover exige número firmado"),
    M("rel-same-release-remark-blocked", "qce/recovery/release.py", (("        if old_id != release_id:\n", "        if True:\n"),), "re-marcar el mismo snapshot es idempotente"),
    M("rel-old-unsigned-not-zero", "qce/recovery/release.py", (("old_approver) or 0  # un estable anterior", "old_approver)  # un estable anterior"),), "estable anterior sin número cuenta como 0"),
    M("rel-stable-marker-json-uncaught", "qce/recovery/release.py", (("except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:", "except (OSError, KeyError, TypeError, RecursionError) as exc:"),), "STABLE ilegible se rechaza (JSON)"),
    M("rel-stable-marker-keys-uncaught", "qce/recovery/release.py", (("except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:", "except (OSError, ValueError, TypeError, RecursionError) as exc:"),), "STABLE ilegible se rechaza (claves)"),
    M("rel-id-binding-off", "qce/recovery/release.py", (('if release_id != expected or m.get("release_id") != expected:', 'if False:'),), "id ligado al contenido"),
    M("rel-symlink-tree-off", "qce/recovery/release.py", (('raise IntegrityError(f"symlink no permitido en el árbol versionado: {p.relative_to(root)}")', 'pass'),), "sin symlinks en el árbol"),
    M("rel-rollback-symlink-off", "qce/recovery/release.py", (('if src.is_symlink() or _has_symlink(root, rel):  # OJO: dst ya está resuelto; hay que mirar la ruta SIN resolver', 'if False:'),), "reversión sin symlinks"),
    M('rel-stable-marker-nonatomic', 'qce/recovery/release.py', (('atomic_write(cur, json.dumps({"release_id": release_id, "approver": approver}).encode("utf-8"), 0o644)', 'cur.write_text(json.dumps({"release_id": release_id, "approver": approver}), encoding="utf-8")'),), 'el marcador STABLE se escribe de forma atómica'),
    M('rel-json-anidado-sin-capturar', 'qce/recovery/release.py', (('except (OSError, ValueError, RecursionError) as exc:', 'except (OSError, ValueError) as exc:'),), 'JSON local demasiado anidado'),
    M('rel-json-no-objeto', 'qce/recovery/release.py', (('if not isinstance(data, dict):', 'if False:'),), 'el JSON local debe ser un objeto'),
    M('rel-manifiesto-sin-lista', 'qce/recovery/release.py', (('if not isinstance(files, dict) or not all(isinstance(h, str) and h.isascii() for h in files.values()):', 'if False:'),), 'manifiesto sin lista de archivos'),
    M('rel-estable-incompleto', 'qce/recovery/release.py', (('if not all(isinstance(st.get(k), str) for k in ("release_id", "approver")):', 'if False:'),), 'marcador STABLE incompleto'),
]
