"""La descarga reintenta los fallos pasajeros del servidor y no los permanentes."""
import io
import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import download  # noqa: E402


def server(monkeypatch, *answers):
    queue, waits = list(answers), []

    def urlopen(url, timeout):
        answer = queue.pop(0)
        if isinstance(answer, int):
            raise urllib.error.HTTPError(url, answer, "x", {}, None)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)
    monkeypatch.setattr(download.urllib.request, "urlopen", urlopen)
    return queue, waits


@pytest.mark.parametrize("failure", [503, 500, 429, urllib.error.URLError("sin red"), ConnectionResetError()])
def test_a_passing_failure_is_retried(monkeypatch, failure):
    queue, waits = server(monkeypatch, failure, failure, b"datos")
    assert download.get("https://x.invalid/f", sleep=waits.append) == b"datos"
    assert waits == [2, 4] and not queue


@pytest.mark.parametrize("code", [403, 404])
def test_a_permanent_failure_is_not_retried(monkeypatch, code):
    queue, waits = server(monkeypatch, code, b"datos")
    with pytest.raises(urllib.error.HTTPError):
        download.get("https://x.invalid/f", sleep=waits.append)
    assert waits == [] and queue == [b"datos"]


def test_it_gives_up_after_the_last_attempt(monkeypatch):
    queue, waits = server(monkeypatch, *[503] * download.ATTEMPTS)
    with pytest.raises(urllib.error.HTTPError):
        download.get("https://x.invalid/f", sleep=waits.append)
    assert len(waits) == download.ATTEMPTS - 1 and not queue
