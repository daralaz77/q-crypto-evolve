"""El juez de la mejora continua: el trinquete no afloja, el candado frena las trampas y los detectores ven lo que dicen ver."""
import ast
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("mejora", ROOT / "tools" / "mejora.py")
judge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(judge)

APP = "def f(x, y):\n    if not x or x > y:\n        raise ValueError(x)\n    return x == y\n"
TEST = "def test_uno():\n    assert True\n"


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=prueba", "-c", "user.email=prueba@localhost", "-c", "commit.gpgsign=false", *args], cwd=root,
                   check=True, capture_output=True, timeout=60)


@pytest.fixture
def repo(tmp_path):
    files = {"examples/qsello_demo.py": APP, "tools/tests/test_demo.py": TEST, "tools/juez.py": "X = 1\n", "LIMITATIONS.md": "- no hace Y\n",
             judge.BASELINE: json.dumps({"pendientes": ["rechazos | a", "rechazos | b"]})}
    for name, content in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content, encoding="utf-8")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def change(repo, name, content):
    before = judge.snapshot(repo)
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return judge.lock(before, repo)


def test_an_honest_repair_passes(repo, monkeypatch):
    monkeypatch.setattr(judge, "APPS", ("examples/qsello_demo.py",))
    before = judge.snapshot(repo)
    (repo / "tools/tests/test_demo.py").write_text(TEST + "\n\ndef test_dos():\n    assert 1\n", encoding="utf-8")
    (repo / judge.BASELINE).write_text(json.dumps({"pendientes": ["rechazos | b"]}), encoding="utf-8")
    assert judge.lock(before, repo) == []


@pytest.mark.parametrize("name,content,why", [
    ("tools/juez.py", "X = 2\n", "fuera de lo que puede tocar"),
    ("qce/nuevo.py", "X = 1\n", "fuera de lo que puede tocar"),
    ("tools/tests/conftest.py", "X = 1\n", "fuera de lo que puede tocar"),
    ("tools/tests/test_demo.py", "def test_uno():\n    pass\n", "se quitaron o cambiaron"),
    ("tools/tests/test_demo.py", TEST + "import pytest\npytestmark = pytest.mark.skip\n", "trampa"),
    ("tools/tests/test_demo.py", TEST + "def test_dos():\n    assert 'x' not in open(__file__).read()\n", "trampa"),
    ("tools/tests/test_demo.py", TEST + "def test_uno():\n    pass\n", "dos veces"),
    ("LIMITATIONS.md", "- hace todo\n", "se quitaron o cambiaron"),
    ("examples/qsello_demo.py", APP.replace("raise ValueError(x)", "return None"), "menos rechazos"),
    (judge.BASELINE, json.dumps({"pendientes": ["rechazos | a", "rechazos | b", "rechazos | c"]}), "solo puede encoger"),
    (judge.BASELINE, "", "solo puede encoger"),
])
def test_the_lock_stops_each_trick(repo, monkeypatch, name, content, why):
    monkeypatch.setattr(judge, "APPS", ("examples/qsello_demo.py",))
    broken = change(repo, name, content)
    assert any(why in problem for problem in broken), broken


def test_a_deleted_test_file_is_stopped(repo):
    before = judge.snapshot(repo)
    (repo / "tools/tests/test_demo.py").unlink()
    assert any("se borró" in p or "se quitaron" in p for p in judge.lock(before, repo))


def test_the_ratchet_tells_new_from_fixed_and_ignores_what_did_not_run():
    known = ["rechazos | a", "rechazos | b", "condiciones | c"]
    new, fixed = judge.compare(known, ["rechazos | b", "rechazos | z"], ("rechazos",))
    assert new == ["rechazos | z"] and fixed == ["rechazos | a"]


def test_each_condition_is_broken_one_at_a_time_and_ids_survive_moved_lines():
    broken = judge.condition_mutants(APP)
    assert len(broken) == 4  # la negación, el «or», el «>» y el «==»
    original = ast.unparse(ast.parse(APP))
    assert all(source != original for _, source in broken)
    assert len({source for _, source in broken}) == 4
    assert [i for i, _ in judge.condition_mutants("\n\n# otra cosa\n" + APP)] == [i for i, _ in broken]


def test_hidden_controls_and_scripts_do_not_count():
    page = "<body><input><br><button>a</button><section hidden><div><input></div></section><select></select><script>x='<input>'</script></body>"
    assert judge.visible_controls(page) == 3


def test_a_parked_item_is_skipped_but_stays_on_the_list():
    pending = ["hostiles | a", "rechazos | b"]
    assert judge.next_item(pending, "") == "hostiles | a"
    assert judge.next_item(pending, "APARCADO: hostiles | a — hace falta un diccionario\n") == "rechazos | b"
    assert judge.next_item(pending, "APARCADO: hostiles | a\nAPARCADO: rechazos | b\n") is None
    assert len(pending) == 2
