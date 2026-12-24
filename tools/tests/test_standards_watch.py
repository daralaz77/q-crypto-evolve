"""`python -m pytest tools/tests -o addopts= -q`"""
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import standards_watch as sw  # noqa: E402

DATA = {"max_dias_sin_verificar": 60, "items": [
    {"id": "a", "verificado": "2026-12-01"}, {"id": "b", "verificado": "2026-09-01"}, {"id": "c", "verificado": None}, {"id": "d", "verificado": "2027-01-01"}]}


def test_each_item_is_classified_by_age_and_missing_dates_are_never_fresh():
    got = {i: s for i, s, _ in sw.evaluar(DATA, date(2026, 12, 21))}
    assert got == {"a": "AL_DIA", "b": "CADUCADO", "c": "POR_VERIFICAR", "d": "POR_VERIFICAR"}  # una fecha futura tampoco cuenta como al día


def test_the_limit_is_inclusive_at_60_days_and_not_beyond():
    d = {"max_dias_sin_verificar": 60, "items": [{"id": "x", "verificado": "2026-10-22"}]}
    assert sw.evaluar(d, date(2026, 12, 21))[0][1] == "AL_DIA"      # 60 días
    assert sw.evaluar(d, date(2026, 12, 22))[0][1] == "CADUCADO"    # 61 días


def test_check_exits_1_when_something_is_stale_and_0_when_all_fresh(tmp_path):
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"max_dias_sin_verificar": 60, "items": [{"id": "a", "tema": "t", "estado": "e", "verificado": "2026-12-01", "fuente": "f", "efecto_en_qce": "n"}]}))
    assert sw.main(["--check", "--today", "2026-12-21", "--file", str(f)]) == 0
    assert sw.main(["--check", "--today", "2027-06-01", "--file", str(f)]) == 1


def test_the_committed_registry_has_every_field_the_report_needs():
    data = json.loads((ROOT / "tools" / "standards.json").read_text(encoding="utf-8"))
    for it in data["items"]:
        assert {"id", "tema", "estado", "verificado", "fuente", "efecto_en_qce"} <= set(it)
        assert it["verificado"] is None or date.fromisoformat(it["verificado"])
