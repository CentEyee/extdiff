"""Track installed VS Code-family extensions against saved baselines."""

import json
import os
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import profile
from .diff import compare, verdict
from .loader import LoadError, Package

EDITOR_DIRS = (".vscode", ".vscode-insiders", ".vscode-oss", ".vscode-server", ".cursor", ".cursor-server", ".windsurf")


MAX_WORKERS = 4


def default_state_file():
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    else:
        base = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    return Path(base) / "extdiff" / "baseline.json"


def default_roots():
    roots = (Path.home() / name / "extensions" for name in EDITOR_DIRS)
    return [r for r in roots if r.is_dir()]


def _read_json(path, fallback):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return fallback
    return value if isinstance(value, type(fallback)) else fallback


def installed(root):
    """Extension directories in use. Editors leave superseded versions behind."""
    root = Path(root)
    obsolete = _read_json(root / ".obsolete", {})
    registry = _read_json(root / "extensions.json", [])
    active = {e.get("relativeLocation") for e in registry if isinstance(e, dict)} - {None}
    dirs = [d for d in sorted(root.iterdir()) if (d / "package.json").is_file() and d.name not in obsolete]
    return [d for d in dirs if d.name in active] if active else dirs


def load_state(path):
    if not Path(path).exists():
        return {}
    try:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            raise ValueError("not a JSON object")
        return state
    except (OSError, ValueError) as exc:
        # Starting over silently would accept every change made so far.
        raise LoadError(f"cannot read baseline {path}: {exc}") from exc


def save_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".baseline-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _profile(path):
    """Return (profile, error message); exactly one is None."""
    try:
        with Package(path) as pkg:
            return profile.build(pkg), None
    except LoadError as exc:
        return None, str(exc)


def _profile_all(paths):
    workers = min(MAX_WORKERS, os.cpu_count() or 1, len(paths))
    if workers < 2:
        return [_profile(p) for p in paths]
    with ProcessPoolExecutor(workers) as pool:
        return list(pool.map(_profile, paths))


def scan(roots, state, accept=False):
    """Compare installed extensions with `state`, updating it in place.

    Changes needing attention stay reported until accepted; harmless ones
    advance the baseline by themselves.
    """
    results = []
    for root in roots:
        saved = state.setdefault(str(Path(root).resolve()), {})
        paths = installed(root)
        for path, (new, error) in zip(paths, _profile_all(paths)):
            if error:
                results.append({"id": path.name, "status": "error", "error": error, "findings": []})
                continue
            old = saved.get(new["id"])
            result = {"id": new["id"], "old_version": None, "new_version": new["version"], "findings": []}
            if old is None:
                result["status"] = "new"
            elif old.get("schema") != profile.SCHEMA:
                result["status"] = "rebaselined"
            else:
                result["old_version"] = old["version"]
                result["findings"] = compare(old, new)
                changed = result["findings"] or old["version"] != new["version"]
                result["status"] = "changed" if changed else "unchanged"
            result["verdict"] = verdict(result["findings"])
            if accept or result["verdict"] == "info":
                saved[new["id"]] = new
            results.append(result)
    return results
