"""Read an extension from a .vsix, .crx, .zip or directory.

Nothing is ever extracted to disk or executed. Extensions are untrusted input,
so reads are bounded to survive zip bombs.
"""

import json
import os
import re
import zipfile
from pathlib import Path

MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_ENTRIES = 100_000


class LoadError(Exception):
    """The input is not an extension we can read."""


def loads_lenient(raw):
    """Parse JSON, tolerating a BOM and whole-line // comments (Chrome allows both)."""
    text = raw.decode("utf-8-sig", errors="replace")
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(re.sub(r"(?m)^[ \t]*//.*$", "", text))


class Package:
    """An extension: `kind` is 'vscode' or 'chrome', `manifest` is parsed JSON."""

    def __init__(self, path):
        self.path = Path(path)
        self._zip = None
        self._prefix = ""
        if self.path.is_dir():
            names = set(os.listdir(self.path))
        elif self.path.is_file():
            try:
                # zipfile locates the archive from its end, so the CRX header
                # in front of the zip data needs no special handling.
                self._zip = zipfile.ZipFile(self.path)
            except (zipfile.BadZipFile, OSError) as exc:
                raise LoadError(f"{path}: not a readable .vsix/.crx/.zip ({exc})") from exc
            names = set(self._zip.namelist())
            if len(names) > MAX_ENTRIES:
                raise LoadError(f"{path}: too many archive entries")
            if "extension/package.json" in names:
                self._prefix = "extension/"
                names = {"package.json"}
        else:
            raise LoadError(f"{path}: no such file or directory")

        if "manifest.json" in names:
            self.kind, manifest = "chrome", "manifest.json"
        elif "package.json" in names:
            self.kind, manifest = "vscode", "package.json"
        else:
            raise LoadError(f"{path}: no package.json or manifest.json found")
        try:
            self.manifest = loads_lenient(self._read(manifest))
        except (ValueError, OSError, RecursionError) as exc:
            raise LoadError(f"{path}: invalid {manifest} ({exc})") from exc
        if not isinstance(self.manifest, dict):
            raise LoadError(f"{path}: {manifest} is not a JSON object")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self._zip:
            self._zip.close()

    def _read(self, name):
        if self._zip:
            try:
                with self._zip.open(self._prefix + name) as fh:
                    return fh.read(MAX_FILE + 1)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, KeyError) as exc:
                raise LoadError(f"{self.path}: cannot read {name} ({exc})") from exc
        with open(self.path / name, "rb") as fh:
            return fh.read(MAX_FILE + 1)

    def files(self):
        """Yield (relative path, bytes, truncated) for every file, sorted by path."""
        total = 0
        for name, reader in self._entries():
            try:
                data = reader()
            except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
                raise LoadError(f"{self.path}: cannot read {name} ({exc})") from exc
            except Exception as exc:  # zlib/lzma errors have no common base class
                raise LoadError(f"{self.path}: corrupt entry {name} ({exc})") from exc
            total += len(data)
            if total > MAX_TOTAL:
                raise LoadError(f"{self.path}: unpacks to more than {MAX_TOTAL >> 30} GiB")
            yield name, data[:MAX_FILE], len(data) > MAX_FILE

    def _entries(self):
        if self._zip:
            # infolist, not namelist: duplicate names are both real entries, and
            # which one an installer uses is ambiguous, so analyse each of them.
            for info in sorted(self._zip.infolist(), key=lambda i: i.filename):
                if info.is_dir() or not info.filename.startswith(self._prefix):
                    continue

                def read(info=info):
                    with self._zip.open(info) as fh:
                        return fh.read(MAX_FILE + 1)

                yield info.filename[len(self._prefix):], read
            return
        found = []
        for root, dirs, names in os.walk(self.path):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for name in names:
                full = os.path.join(root, name)
                if os.path.isfile(full) and not os.path.islink(full):
                    found.append(os.path.relpath(full, self.path).replace(os.sep, "/"))
        for name in sorted(found):
            yield name, lambda name=name: self._read(name)
