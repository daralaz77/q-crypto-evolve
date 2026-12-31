"""La mutación semanal sustituye `mutation._pytest` por la suya: tiene que recibir lo mismo que la original y pasárselo igual a pytest."""
import importlib.util
import subprocess
from pathlib import Path

from qce.evolve import mutation

ROOT = Path(__file__).resolve().parents[2]


def test_the_weekly_runner_gives_pytest_the_same_as_the_local_one(tmp_path, monkeypatch):
    original = mutation._pytest
    monkeypatch.setattr(mutation, "_pytest", original)  # cargar el script la reemplaza: así se restaura al terminar
    spec = importlib.util.spec_from_file_location("mutation_ci", ROOT / "benchmarks" / "mutation_ci.py")
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kwargs: calls.append((args, kwargs)))

    original(tmp_path, 7, ("--collect-only", "tests/test_x.py::test_y"))
    mutation._pytest(tmp_path, 7, ("--collect-only", "tests/test_x.py::test_y"))

    (local_args, local), (weekly_args, weekly) = calls
    env = dict(weekly.pop("env"))
    assert env.pop("TMPDIR")  # lo único que añade: un directorio temporal propio por mutante
    assert env == local.pop("env")
    assert weekly_args == local_args and weekly == local
