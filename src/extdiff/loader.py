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
            try:
                names = set(os.listdir(self.path))
            except OSError as exc:
                raise LoadError(f"{path}: cannot read directory ({exc})") from exc
        elif self.path.is_file():
            try:
                # zipfile locates the archive from its end, so the CRX header
                # in front of the zip data needs no special handling.
                self._zip = zipfile.ZipFile(self.path)
            except Exception as exc:  # malformed archives raise many different types
                raise LoadError(f"{path}: not a readable .vsix/.crx/.zip ({exc})") from exc
            entries = self._zip.namelist()
            names = set(entries)
            if len(entries) > MAX_ENTRIES:
                raise LoadError(f"{path}: too many archive entries")
            if len(entries) != len(names):
                # Which copy an installer uses is ambiguous, so one could hide the other.
                raise LoadError(f"{path}: archive contains duplicate file names")
            if "extension/package.json" in names:
                self._prefix = "extension/"
                names = {"package.json"}
        else:
            raise LoadError(f"{path}: no such file or directory")

        # Either kind may ship an unrelated file with the other's manifest name.
        if "manifest.json" in names:
            self.kind, self.manifest = "chrome", self._load_manifest("manifest.json")
            if "manifest_version" in self.manifest or "package.json" not in names:
                return
        if "package.json" not in names:
            raise LoadError(f"{path}: no package.json or manifest.json found")
        self.kind, self.manifest = "vscode", self._load_manifest("package.json")

    def _load_manifest(self, name):
        try:
            manifest = loads_lenient(self._read(name))
        except (ValueError, OSError, RecursionError) as exc:
            raise LoadError(f"{self.path}: invalid {name} ({exc})") from exc
        if not isinstance(manifest, dict):
            raise LoadError(f"{self.path}: {name} is not a JSON object")
        return manifest

    def read_json(self, name):
        """Return an optional JSON object from the package, or {} if unusable."""
        try:
            return self._load_manifest(name)
        except LoadError:
            return {}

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
            except Exception as exc:  # zlib/lzma errors have no common base class
                raise LoadError(f"{self.path}: cannot read {name} ({exc})") from exc
        with open(self.path / name, "rb") as fh:
            return fh.read(MAX_FILE + 1)

    def files(self):
        """Yield (relative path, bytes, truncated) for every file, sorted by path."""
        total = 0
        for name, reader in self._entries():
            try:
                data = reader()
            except LoadError:
                raise
            except Exception as exc:  # zlib/lzma errors have no common base class
                raise LoadError(f"{self.path}: cannot read {name} ({exc})") from exc
            total += len(data)
            if total > MAX_TOTAL:
                raise LoadError(f"{self.path}: unpacks to more than {MAX_TOTAL >> 30} GiB")
            yield name, data[:MAX_FILE], len(data) > MAX_FILE

    def _entries(self):
        if self._zip:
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
