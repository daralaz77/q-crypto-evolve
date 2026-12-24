"""Mutación «prueba matadora primero»: acelera el arnés SIN cambiar lo que significa detectar o sobrevivir.

Regla que estas pruebas fijan: el caché `benchmarks/mutation_killers.json` solo puede ADELANTAR una detección (si la prueba cacheada falla sobre el mutante, la batería
completa, que la contiene, también fallaría). Nunca puede declarar un superviviente ni una detección que la batería completa no daría, y no es de confianza (puede estar
viejo, roto o ser hostil). Aquí se usa pytest de verdad sobre un proyecto mínimo; no hay dobles.
"""
import json

import pytest

from qce.evolve import mutation
from tests.test_audit_findings import mini_project


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = mini_project(tmp_path)
    (r / "tests" / "test_a_unrelated.py").write_text("def test_ok():\n    assert True\n")
    monkeypatch.setattr(mutation, "MUTANTS", [
        mutation.Mutant("real", "qce/m.py", (("return True", "return False"),), "g"),
        mutation.Mutant("CANARY-noop", "qce/m.py", (("if x in (1, 2):", "if (x in (1, 2)):"),), "g", "canary"),
    ])
    return r


def cache(root):
    return json.loads((root / mutation.KILLERS_FILE).read_text(encoding="utf-8"))


def by_name(result):
    return {d["name"]: d for d in result["detail"]}


def test_the_first_run_records_which_test_killed_each_mutant_and_the_canary_is_never_recorded(root):
    r = mutation.run_mutants(root)
    assert r["score"] == 1.0 and r["killer_first"] == 0 and r["killers_valid"] is None   # sin caché: comportamiento de siempre
    assert cache(root) == {"real": "tests/test_m.py::test_f"}


def test_the_second_run_kills_with_the_cached_test_alone_and_gives_the_same_verdicts(root):
    first = mutation.run_mutants(root)
    second = mutation.run_mutants(root)
    assert second["killer_first"] == 1 and second["killers_valid"] is True
    assert by_name(second)["real"]["fast"] is True and by_name(second)["CANARY-noop"]["fast"] is False
    for k in ("score", "killed", "survivors", "canary_ok", "declared_equivalent"):
        assert second[k] == first[k]


def test_a_stale_cached_test_that_does_not_catch_the_mutant_falls_back_to_the_full_suite_and_is_not_a_survivor(root):
    (root / "benchmarks").mkdir()
    (root / mutation.KILLERS_FILE).write_text(json.dumps({"real": "tests/test_a_unrelated.py::test_ok"}))
    r = mutation.run_mutants(root)
    real = by_name(r)["real"]
    assert real["killed"] is True and real["fast"] is False and r["survivors"] == []      # la batería completa decide
    assert cache(root)["real"] == "tests/test_m.py::test_f"                               # y el caché se corrige solo


def test_a_cached_entry_can_never_make_a_surviving_mutant_look_killed_or_hide_it(root):
    (root / "benchmarks").mkdir()
    (root / mutation.KILLERS_FILE).write_text(json.dumps({"CANARY-noop": "tests/test_m.py::test_f", "real": "tests/test_m.py::test_f"}))
    r = mutation.run_mutants(root)
    assert by_name(r)["CANARY-noop"]["killed"] is False and r["canary_ok"] is True        # el canario sigue sobreviviendo


def test_cached_tests_that_fail_alone_on_the_unmutated_code_disable_the_whole_cache(root):
    # Dependen del orden: en la batería pasan (test_set antes), SOLAS fallan. «Falla sola» no probaría una detección, así que el caché entero se descarta.
    (root / "tests" / "test_b_order.py").write_text("import qce.m as m\n\n\ndef test_set():\n    m.FLAG = True\n\n\ndef test_needs_state():\n    assert getattr(m, 'FLAG', False)\n")
    (root / "benchmarks").mkdir()
    (root / mutation.KILLERS_FILE).write_text(json.dumps({"real": "tests/test_b_order.py::test_needs_state"}))
    r = mutation.run_mutants(root)
    assert r["killers_valid"] is False and r["killer_first"] == 0
    assert r["killed"] == 1 and r["survivors"] == [] and r["score"] == 1.0 and r["canary_ok"] is True


def test_a_cached_test_that_does_not_exist_is_dropped_alone_and_pruned(root):
    (root / "benchmarks").mkdir()
    (root / mutation.KILLERS_FILE).write_text(json.dumps({"real": "tests/test_m.py::test_f", "otro": "tests/test_m.py::test_gone"}))
    r = mutation.run_mutants(root)
    assert r["killers_valid"] is True and r["killers_discarded"] == 1 and r["killer_first"] == 1
    assert cache(root) == {"real": "tests/test_m.py::test_f"}


def test_a_cached_test_that_fails_alone_is_dropped_without_dragging_the_rest(root):
    (root / "tests" / "test_b_order.py").write_text("import qce.m as m\n\n\ndef test_set():\n    m.FLAG = True\n\n\ndef test_needs_state():\n    assert getattr(m, 'FLAG', False)\n")
    (root / "benchmarks").mkdir()
    (root / mutation.KILLERS_FILE).write_text(json.dumps({"real": "tests/test_m.py::test_f", "otro": "tests/test_b_order.py::test_needs_state"}))
    r = mutation.run_mutants(root)
    assert r["killers_valid"] is True and r["killers_discarded"] == 1 and r["killer_first"] == 1


def test_a_case_name_that_only_exists_under_the_mutant_is_recorded_as_the_whole_test(root):
    # El nombre del caso sale del código: sin mutar es test_p[True]; bajo el mutante, test_p[False]. Guardar ese nombre inutilizaría el caché.
    (root / "tests" / "test_0_param.py").write_text("import pytest\n\nimport qce.m as m\n\n\n@pytest.mark.parametrize('v', [m.f(1)])\ndef test_p(v):\n    assert v\n")
    first = mutation.run_mutants(root)
    assert first["survivors"] == [] and cache(root) == {"real": "tests/test_0_param.py::test_p"}
    second = mutation.run_mutants(root)
    assert second["killer_first"] == 1 and second["killers_discarded"] == 0 and second["survivors"] == []


def test_hostile_or_broken_cache_files_are_ignored(root):
    (root / "benchmarks").mkdir()
    path = root / mutation.KILLERS_FILE
    path.write_text(json.dumps({"a": "-x", "b": "../tests/x.py::t", "g": "tests/../../etc/x.py::t", "c": "tests/t.py::ok", "d": 5, "e": "tests/x.py", "f": "--rootdir=/::x"}))
    assert mutation.load_killers(root) == {"c": "tests/t.py::ok"}
    for bad in ("no es json", "[1, 2]", "null", ""):
        path.write_text(bad)
        assert mutation.load_killers(root) == {}
    path.unlink()
    assert mutation.load_killers(root) == {}


def test_the_failing_test_is_read_from_pytest_output_and_only_if_it_looks_like_a_test_id():
    out = "FAILED tests/test_m.py::test_f - assert False\n1 failed in 0.1s\n"
    assert mutation._killer_of(out) == "tests/test_m.py::test_f"
    assert mutation._killer_of("FAILED tests/t.py::test_p[a b-1] - boom") == "tests/t.py::test_p[a b-1]"
    assert mutation._killer_of("3 passed in 0.1s") is None
    assert mutation._killer_of("FAILED -x::y - nope") is None


def test_the_cache_is_written_sorted_and_without_leftovers(root):
    mutation.run_mutants(root)
    text = (root / mutation.KILLERS_FILE).read_text(encoding="utf-8")
    assert text.endswith("\n") and list(json.loads(text)) == sorted(json.loads(text))
    assert not (root / "benchmarks" / "mutation_killers.tmp").exists()
