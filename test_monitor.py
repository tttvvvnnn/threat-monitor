from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests

from main import LEVELS, assess
from sources import Reputation, analyze


@pytest.mark.parametrize("score,index", [(24,0),(25,1),(49,1),(50,2),(74,2),(75,3),(100,3)])
def test_levels(score, index):
    points = 20 if score >= 50 else 0
    count = min((score - points) // 2, 15)
    while (score - points - 2*count) % 5:
        count -= 1
    row = assess(dict(count=count, severity=points), (score-points-2*count)//5, [25,50,75])
    assert (row["score"], row["level"]) == (score, LEVELS[index])


def test_log():
    content = "bad\n" + Path("data/eve.json").read_text(encoding="utf8")
    path = Mock(spec=Path)
    path.open.side_effect = lambda **kwargs: StringIO(content)
    assert len(analyze(path, 10)) == 5
    assert len(analyze(path, 13)) == 4


@patch("sources.requests.get")
def test_cache(get):
    get.return_value.json.return_value = {"data":{"attributes":{"last_analysis_stats":{"malicious":4}}}}
    client = Reputation("test", 0)
    assert client.lookup("1.1.1.1") == client.lookup("1.1.1.1") == 4
    get.assert_called_once()


@patch("sources.requests.get", return_value=Mock(status_code=429))
def test_limit(get):
    client = Reputation("test", 0)
    assert client.lookup("1.1.1.1") is None
    assert client.lookup("8.8.8.8") is None
    get.assert_called_once()


@patch("sources.requests.get", side_effect=requests.Timeout)
def test_timeout(get):
    assert Reputation("test", 0).lookup("1.1.1.1") is None
    get.assert_called_once()

