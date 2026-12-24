from pathlib import Path

import pytest

from nighthawk.scope import ScopeError, is_in_scope, load_scope


def test_exact_ip_match():
    assert is_in_scope("10.10.11.23", ["10.10.11.23"])


def test_cidr_match():
    assert is_in_scope("10.10.11.23", ["10.10.11.0/24"])


def test_cidr_does_not_match_outside():
    assert not is_in_scope("10.10.12.23", ["10.10.11.0/24"])


def test_hostname_is_exact_match():
    assert is_in_scope("box.lab", ["box.lab"])
    assert not is_in_scope("sub.box.lab", ["box.lab"])


def test_scope_loader(tmp_path: Path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "targets:\n  - id: test\n    hosts:\n      - '10.10.10.2'\n",
        encoding="utf-8",
    )
    assert load_scope(scope_file) == ["10.10.10.2"]


def test_empty_scope_rejected(tmp_path: Path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("targets: []\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope(scope_file)
