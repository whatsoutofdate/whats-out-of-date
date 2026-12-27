import textwrap

import pytest

from app.engine import Engine


@pytest.fixture
def load(tmp_path):
    """Write a config (and optional user preset and item files) to a temp folder and load it."""
    def _load(config: str, presets: dict = None, items: dict = None):
        cfg = tmp_path / "config"
        (cfg / "presets").mkdir(parents=True, exist_ok=True)
        (cfg / "config.yaml").write_text(textwrap.dedent(config), encoding="utf-8")
        for name, body in (presets or {}).items():
            (cfg / "presets" / name).write_text(textwrap.dedent(body), encoding="utf-8")
        for name, body in (items or {}).items():
            (cfg / "items").mkdir(exist_ok=True)
            (cfg / "items" / name).write_text(textwrap.dedent(body), encoding="utf-8")
        return Engine(str(cfg / "config.yaml"), str(tmp_path / "data"))
    return _load
