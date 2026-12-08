"""Stage and configure the seeded demo workspace used by `ep demo`."""

from __future__ import annotations

import shutil
import stat
import subprocess
from pathlib import Path

from ..config import (
    RetentionDeclaration,
    RetentionManifest,
    default_config,
    write_config,
    write_manifest,
)
from ..models import FieldType

DEMO_MARKER = ".erasureproof-demo"
SITE_DIR = Path(__file__).resolve().parent / "site"
PATCH_PATH = Path(__file__).resolve().parents[1] / "fixes" / "demo-hardening.patch"


class DemoStageError(RuntimeError):
    pass


def _force_remove(path: Path) -> None:
    def _onexc(func, target, exc):  # type: ignore[no-untyped-def]
        try:
            Path(target).chmod(stat.S_IWRITE | stat.S_IREAD)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onexc=_onexc)


def _git(workspace: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(workspace), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
        timeout=120,
    )


def stage_demo(workspace: Path, *, fresh: bool = False) -> Path:
    """Create or validate the demo workspace. Returns the app directory."""
    workspace = workspace.resolve()
    marker = workspace / DEMO_MARKER
    if workspace.exists() and any(workspace.iterdir()):
        if fresh and marker.exists():
            _force_remove(workspace)
        elif not marker.exists():
            raise DemoStageError(
                f"{workspace} is not empty and was not created by ErasureProof. "
                "Pass an empty/new directory or remove it yourself."
            )
    workspace.mkdir(parents=True, exist_ok=True)
    marker.write_text(
        "This directory is a disposable ErasureProof demo workspace.\n", encoding="utf-8"
    )
    gitignore = workspace / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text(
            "__pycache__/\n"
            "*.pyc\n"
            ".pytest_cache/\n"
            "erasureproof-out/\n"
            "ep-out/\n"
            "data-*/\n"
            "logs/\n"
            "verify/\n"
            "erasureproof.*.yaml\n"
            "erasureproof.yaml\n",
            encoding="utf-8",
        )
    app_dir = workspace / "app"
    if not app_dir.exists():
        app_dir.mkdir(parents=True)
        for source in SITE_DIR.iterdir():
            if source.is_file():
                shutil.copy2(source, app_dir / source.name)
    _ensure_git(workspace)
    # A previous fix run may have left the workspace on its fix branch. Every
    # demo starts from the seeded, buggy baseline.
    reset_to_baseline(workspace)
    return app_dir


def _ensure_git(workspace: Path) -> None:
    if not (workspace / ".git").exists():
        _git(workspace, ["init", "-q", "-b", "main"])
    # Keep commits working on machines without a global git identity.
    _git(workspace, ["config", "user.name", "ErasureProof Demo"], check=False)
    _git(workspace, ["config", "user.email", "demo@canary.invalid"], check=False)
    # Deterministic line endings so the recorded replay patch always applies.
    _git(workspace, ["config", "core.autocrlf", "false"], check=False)
    _git(workspace, ["config", "core.safecrlf", "false"], check=False)
    _git(workspace, ["add", "-A"])
    status = _git(workspace, ["status", "--porcelain"])
    if status.stdout.strip():
        _git(workspace, ["commit", "-q", "-m", "baseline: seeded demo app"])
    tags = _git(workspace, ["tag", "--list", "ep-baseline"]).stdout.strip()
    if not tags:
        _git(workspace, ["tag", "ep-baseline"])


def reset_to_baseline(workspace: Path) -> None:
    """Return the demo repo to its seeded, buggy baseline.

    Only the demo workspace (marked by ``.erasureproof-demo``) is reset, and
    only the app directory is cleaned. Run data and evidence survive.
    """
    _git(workspace, ["checkout", "-B", "main", "ep-baseline"])
    _git(workspace, ["checkout", "--", "app"])
    _git(workspace, ["clean", "-q", "-fd", "--", "app"])


def write_demo_files(
    workspace: Path,
    *,
    data_dir: Path,
    base_url: str,
    config_name: str = "erasureproof.yaml",
) -> Path:
    config = default_config(
        app_name="canary-kitchen",
        base_url=base_url,
        data_dir=data_dir.as_posix(),
        repo=workspace.as_posix(),
    )
    config.report.out_dir = (workspace / "erasureproof-out").as_posix()
    config.policy.manifest = (workspace / "erasureproof.retention.yaml").as_posix()
    config_path = workspace / config_name
    write_config(config_path, config)
    write_manifest(
        workspace / "erasureproof.retention.yaml",
        RetentionManifest(
            app="canary-kitchen",
            declarations=[
                RetentionDeclaration(
                    id="invoice-orders-db",
                    sink="app-db",
                    location="orders#*",
                    fields=[FieldType.NAME, FieldType.ADDRESS],
                    basis="invoice and tax-record retention (demo declaration)",
                    citation="Declared by the demo app owner. Not a legal opinion.",
                    max_days=2920,
                ),
                RetentionDeclaration(
                    id="invoice-object-store",
                    sink="object-store",
                    location="invoices/*",
                    fields=[FieldType.NAME, FieldType.ADDRESS],
                    basis="invoice objects retained for tax records (demo declaration)",
                    citation="Declared by the demo app owner. Not a legal opinion.",
                    max_days=2920,
                ),
            ],
        ),
    )
    return config_path


def reset_data_dir(path: Path, workspace: Path) -> None:
    path = path.resolve()
    if workspace.resolve() not in path.parents:
        raise DemoStageError(f"refusing to reset a data dir outside the workspace: {path}")
    if not path.name.startswith("data-"):
        raise DemoStageError(f"refusing to reset non-demo data dir: {path}")
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def cleanup_verify_worktrees(workspace: Path) -> None:
    verify_root = workspace / "verify"
    listing = _git(workspace, ["worktree", "list", "--porcelain"], check=False).stdout
    current_path: Path | None = None
    for line in listing.splitlines():
        if line.startswith("worktree "):
            current_path = Path(line[len("worktree ") :]).resolve()
            if current_path.parent == verify_root.resolve():
                _git(workspace, ["worktree", "remove", "--force", str(current_path)], check=False)
    if verify_root.exists():
        shutil.rmtree(verify_root, ignore_errors=True)
    _git(workspace, ["worktree", "prune"], check=False)
