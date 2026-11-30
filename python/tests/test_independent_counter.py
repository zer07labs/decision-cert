"""The independent counter (written from spec v1.6 alone) reproduces every counting vector's expectation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from independent_counter import count, resolve

VECTORS = Path(__file__).resolve().parents[2] / "fixtures" / "v1.6-counting"
UNITS = sorted((VECTORS / "units").glob("*.json"))
STOPS = sorted((VECTORS / "stop").glob("*.json"))


def _load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_vectors_present() -> None:
    assert UNITS and STOPS


@pytest.mark.parametrize("path", UNITS, ids=[p.stem for p in UNITS])
def test_units_vector(path: Path) -> None:
    v = _load(path)
    assert resolve(v["attempt"], v["records"]) == v["expect"]


@pytest.mark.parametrize("path", STOPS, ids=[p.stem for p in STOPS])
def test_stop_vector(path: Path) -> None:
    v = _load(path)
    assert count(v["attempt"], v["records"]) == v["expect"]
