"""Config defaults and reporting helpers."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from erasureproof.cli import app
from erasureproof.config import default_config, dump_config, load_config
from erasureproof.util import glob_match


def test_default_config_excludes_erase_from_exercise_order() -> None:
    config = default_config(
        app_name="demo",
        base_url="http://127.0.0.1:8090",
        data_dir="./data",
    )
    assert config.flows.erase == "erase"
    assert "erase" in config.flows.steps
    assert "erase" not in config.flows.order


def test_config_roundtrip(tmp_path: Path) -> None:
    config = default_config(
        app_name="demo",
        base_url="http://127.0.0.1:8090",
        data_dir="./data",
    )
    path = tmp_path / "erasureproof.yaml"
    path.write_text(dump_config(config), encoding="utf-8")
    loaded = load_config(path)
    assert loaded.config.app.name == "demo"
    assert loaded.config.flows.order == config.flows.order
    assert loaded.config.sinks[0].id == "app-db"


def test_glob_semantics() -> None:
    assert glob_match("orders#1.customer_name", "orders#*")
    assert glob_match("invoices/inv-1.json:4", "invoices/*")
    assert not glob_match("users#1.email", "orders#*")


def test_glob_has_no_basename_fallback() -> None:
    # A declaration for the live table must not silently cover a backup path
    # whose basename happens to match.
    assert not glob_match("backups/orders#1.customer_name", "orders#*")
    assert glob_match("backups/orders#1.customer_name", "**/orders#*")
    # Filesystem-style Windows separators are normalised, not basename matched.
    assert not glob_match("backups\\orders#1.customer_name", "orders#*")


def test_cli_version_and_init(tmp_path: Path, monkeypatch) -> None:
    runner = CliRunner()
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "ErasureProof" in result.stdout

    monkeypatch.chdir(tmp_path)
    created = runner.invoke(app, ["init", "--app-name", "demo"])
    assert created.exit_code == 0
    assert (tmp_path / "erasureproof.yaml").exists()
    assert (tmp_path / "erasureproof.retention.yaml").exists()
    again = runner.invoke(app, ["init", "--app-name", "demo"])
    assert again.exit_code != 0


def test_cli_map_redacts_sink_credentials(tmp_path: Path) -> None:
    secret = "Super" + "Secret123"
    config = tmp_path / "erasureproof.yaml"
    config.write_text(
        f"""version: 1
app:
  name: secret-fixture
  repo: .
  base_url: http://127.0.0.1:1
flows:
  order: []
  erase: erase
  steps: {{}}
sinks:
  - id: app-db
    kind: postgres
    options:
      dsn: postgresql://qa_user:{secret}@127.0.0.1:5432/app
report:
  out_dir: out
""",
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["map", "-c", str(config)])

    assert result.exit_code == 0
    assert secret not in result.stdout
    assert "qa_user:***@" in result.stdout
