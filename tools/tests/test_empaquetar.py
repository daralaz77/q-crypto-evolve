"""El paquete para enviar: se basta solo, no lleva nada privado, conserva el doble clic y el preparador explica lo que falta."""
import importlib.util
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("empaquetar", ROOT / "examples" / "empaquetar.py")
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)

LAUNCHERS = ["examples/QSello.command", "examples/QSelloDistancia.command", "examples/EnviarQSello.command", "examples/preparar.sh"]


@pytest.fixture(scope="module")
def unpacked(tmp_path_factory):
    folder = tmp_path_factory.mktemp("envio")
    archive = pack.write(folder)
    with zipfile.ZipFile(archive) as z:
        z.extractall(folder)
        modes = {i.filename: i.external_attr >> 16 for i in z.infolist()}
    return folder / pack.TOP, modes


def test_the_package_carries_only_what_the_apps_need(unpacked):
    _, modes = unpacked
    names = [n.removeprefix(f"{pack.TOP}/") for n in modes]
    assert all(n.startswith("qce/") and n.endswith(".py") for n in names if n not in (*pack.FILES, *pack.LAUNCHERS, "LEEME.txt"))
    assert not any(part in n for n in names for part in (".venv", "__pycache__", ".git", ".key", ".qsel", "trust/", "tests/"))


def test_launchers_keep_the_right_to_run(unpacked):
    _, modes = unpacked
    executable = {n.removeprefix(f"{pack.TOP}/") for n, mode in modes.items() if mode & 0o111}
    assert executable == {*pack.LAUNCHERS, "examples/preparar.sh", "examples/QSello.command", "examples/QSelloDistancia.command"}


def test_the_same_code_gives_the_same_file(tmp_path):
    first, second = pack.write(tmp_path), pack.write(tmp_path)
    assert first != second and first.read_bytes() == second.read_bytes()  # no sobrescribe y es reproducible


def test_the_unpacked_apps_work_on_their_own(unpacked, tmp_path):
    """Importa y sella usando SOLO los archivos del paquete (con las dependencias de este Python)."""
    top, _ = unpacked
    script = (
        "import sys, secrets; from pathlib import Path\n"
        "top, data = Path(sys.argv[1]), Path(sys.argv[2])\n"
        "sys.path[:0] = [str(top), str(top / 'examples')]\n"
        "import qce, qsello_distancia as d, qsello_facil as f\n"
        "assert all(Path(m.__file__).resolve().is_relative_to(top.resolve()) for m in (qce, d, f))\n"
        "for n in ('Ana', 'Bea', 'Carla'): d.create_identity(data / n, n, secrets.token_urlsafe(12))\n"
        "cards = [(data / n / 'yo' / 'tarjeta.json').read_bytes() for n in ('Ana', 'Bea', 'Carla')]\n"
        "codes = [d.card_code(d.read_card(c)) for c in cards]\n"
        "print(d.create_box(data / 'Ana', 'x', b'hola', None, cards, codes))\n"
    )
    done = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(top), str(tmp_path)], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr


def run_setup(folder: Path, **env) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(folder / "examples" / "preparar.sh")], capture_output=True, text=True, encoding="utf-8", timeout=120,
                          stdin=subprocess.DEVNULL, env=os.environ | env)


@pytest.fixture
def fresh(unpacked, tmp_path):
    return Path(shutil.copytree(unpacked[0], tmp_path / "QSello"))


def test_without_python_it_explains_what_to_do_and_changes_nothing(fresh):
    done = run_setup(fresh, QSELLO_PYTHONS="python-que-no-existe")
    assert done.returncode == 1 and "python.org/downloads" in done.stdout and not (fresh / ".venv").exists()


def test_a_folder_it_did_not_create_is_never_cleared(fresh):
    keep = fresh / ".venv" / "no-tocar"
    keep.parent.mkdir()
    keep.write_text("mío", encoding="utf-8")
    done = run_setup(fresh)
    assert done.returncode == 1 and "no creó Q-Sello" in done.stdout and keep.read_text(encoding="utf-8") == "mío"


def test_an_environment_that_already_works_is_left_alone(fresh):
    bin_dir = fresh / ".venv" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    (bin_dir / "python").chmod(0o755)
    done = run_setup(fresh, QSELLO_PYTHONS="python-que-no-existe")
    assert done.returncode == 0 and done.stdout == "" and sorted(p.name for p in (fresh / ".venv").iterdir()) == ["bin"]


@pytest.mark.parametrize("name", LAUNCHERS)
def test_every_launcher_is_valid_shell_and_executable(name):
    assert (ROOT / name).stat().st_mode & 0o111
    assert subprocess.run(["bash", "-n", str(ROOT / name)], capture_output=True, timeout=30).returncode == 0
