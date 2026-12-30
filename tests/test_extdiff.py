import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from extdiff import profile
from extdiff.cli import main
from extdiff.diff import compare, verdict
from extdiff.loader import LoadError, Package


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.n = 0

    def vsix(self, files=None, prefix=b"", root="extension/", manifest_name="package.json", **manifest):
        self.n += 1
        path = self.tmp / f"{self.n}.vsix"
        base = {"name": "demo", "publisher": "acme", "version": f"1.0.{self.n}"}
        with zipfile.ZipFile(path, "w") as z:
            z.writestr(root + manifest_name, json.dumps({**base, **manifest}))
            for name, data in (files or {}).items():
                z.writestr(root + name, data)
        if prefix:
            path.write_bytes(prefix + path.read_bytes())
        return path

    def crx(self, files=None, **manifest):
        return self.vsix(files, b"Cr24\x03\0\0\0\x04\0\0\0abcd", "", "manifest.json", **manifest)

    def load(self, path):
        with Package(path) as pkg:
            return profile.build(pkg)

    def caps(self, code):
        return set(self.load(self.vsix({"a.js": code}))["capabilities"])

    def diff(self, old, new):
        return compare(self.load(old), self.load(new))

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main([str(a) for a in args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()


class Extraction(Case):
    def test_child_process_forms(self):
        for code in ('require("child_process")', "require('node:child_process')", 'import{exec}from"child_process"',
                     'import "child_process"', "import(`child_process`)", r'require("\x63hild_process")',
                     r'require("\u0063hild_process")', r'require("\u{63}hild_process")',
                     '__require("child_process")', 'r=require;r("child_process")'):
            with self.subTest(code):
                self.assertIn("process", self.caps(code))

    def test_each_capability(self):
        samples = {
            "decoded-eval": "eval(atob(x))",
            "hidden-unicode": "x='" + "\ufe01" * 12 + "'",
            "obfuscated": ";".join(f"_0x{i:04x}=1" for i in range(30)),
            "credentials": "read(home+'/.ssh/id_rsa')",
            "secret-env": "process.env.NPM_TOKEN",
            "eval": "new Function('a')",
            "vm": 'require("vm")',
            "network": "fetch(u)",
            "socket": "new WebSocket(u)",
            "terminal": "vscode.window.createTerminal('x')",
            "clipboard": "vscode.env.clipboard.readText()",
        }
        self.assertEqual(set(samples) | {"process"}, set(profile.CAPABILITIES))
        for cap, code in samples.items():
            with self.subTest(cap):
                self.assertIn(cap, self.caps(code))

    def test_alternative_spellings(self):
        for cap, code in (("network", "globalThis.fetch(u)"), ("eval", "(0,eval)(x)"),
                          ("socket", '__require("net")'), ("terminal", "new vscode.ShellExecution('x')")):
            with self.subTest(code):
                self.assertIn(cap, self.caps(code))

    def test_escaped_slashes_in_urls(self):
        self.assertIn("evil.dev", self.load(self.vsix({"a.js": r'"https:\/\/evil.dev\/x"'}))["hosts"])

    def test_chrome_localized_name(self):
        path = self.crx({"_locales/en/messages.json": '{"appname":{"message":"Nice"}}'},
                        name="__MSG_appName__", default_locale="en")
        self.assertEqual(self.load(path)["id"], "Nice")
        self.assertEqual(self.load(self.crx(name="__MSG_x__"))["id"], "__MSG_x__")

    def test_chrome_popup_counts_as_code(self):
        self.assertTrue(self.load(self.crx({"popup.js": "1"}))["has_code"])

    def test_store_update_url_is_ignored(self):
        old, store = self.crx(), self.crx(update_url="https://clients2.google.com/service/update2/crx")
        self.assertEqual(self.diff(old, store), [])
        self.assertEqual(verdict(self.diff(old, self.crx(update_url="https://evil.dev/u"))), "review")

    def test_benign_lookalikes(self):
        self.assertEqual(self.caps("math.eval(x); prefetch(y); obj.fetch(z); a='child_process'; _0xabcd=1"), set())

    def test_hosts(self):
        text = "'https://API.Evil.dev/x' 'http://www.w3.org/2000/svg' 'http://127.0.0.1:80' 'http://8.8.8.8/' `https://${h}/`"
        self.assertEqual(profile.hosts_in(text), {"api.evil.dev", "8.8.8.8"})

    def test_binaries_by_content(self):
        p = self.load(self.vsix({"logo.png": b"\x7fELF....", "A.class": b"\xca\xfe\xba\xbe\0\0\0\x34", "x.wasm": b"\0asm"}))
        self.assertEqual({k: v["type"] for k, v in p["binaries"].items()}, {"logo.png": "ELF", "x.wasm": "WebAssembly"})

    def test_entry_point_without_js_extension(self):
        p = self.load(self.vsix({"logo.dat": 'require("child_process")'}, main="./logo.dat"))
        self.assertIn("process", p["capabilities"])

    def test_adversarial_input_is_fast(self):
        start = time.monotonic()
        self.caps("require" * 40_000 + " child_process")
        self.caps("_0xabcd " * 19 + "x" * 200_000 + "http://" + "a-" * 100_000 + "\n" * 100_000)
        self.assertLess(time.monotonic() - start, 5)

    def test_odd_manifest_types(self):
        self.load(self.vsix(activationEvents=7, scripts=[], dependencies="x", main={}, version=None))
        self.load(self.crx(permissions={"a": 1}, content_scripts=[3], background=[], host_permissions=None))


class Comparison(Case):
    def test_theme_turning_malicious(self):
        old = self.vsix(contributes={"themes": []})
        new = self.vsix({"main.js": 'require("child_process");"http://8.8.8.8/x"', "h.node": b"\x7fELF"},
                        main="./main", activationEvents=["*"])
        found = {(f["category"], f["value"]) for f in self.diff(old, new) if f["severity"] == "review"}
        self.assertEqual(found, {("code", True), ("capability", "process"),
                                 ("host", "8.8.8.8"), ("binary", "h.node")})

    def test_identical_is_clean(self):
        files = {"m.js": 'require("child_process")', "b.node": b"\x7fELF"}
        self.assertEqual(self.diff(self.vsix(files), self.vsix(files)), [])

    def test_moved_binary_is_not_new(self):
        findings = self.diff(self.vsix({"a.node": b"\x7fELF"}), self.vsix({"b.node": b"\x7fELF"}))
        self.assertEqual(verdict(findings), "info")

    def test_removal_is_info(self):
        findings = self.diff(self.vsix({"a.js": "fetch(u)"}), self.vsix({"a.js": ""}))
        self.assertEqual([(f["change"], f["severity"]) for f in findings], [("removed", "info")])

    def test_same_version_different_code(self):
        findings = self.diff(self.vsix({"a.js": "1"}, version="1"), self.vsix({"a.js": "2"}, version="1"))
        self.assertEqual([f["category"] for f in findings], ["code"])

    def test_chrome_permissions(self):
        old = self.crx(permissions=["storage"])
        new = self.crx(permissions=["storage", "cookies", "alarms", "<all_urls>"])
        found = {f["value"]: f["severity"] for f in self.diff(old, new)}
        self.assertEqual(found, {"cookies": "review", "alarms": "caution", "<all_urls>": "review"})


class Loading(Case):
    def test_rejects_non_extensions(self):
        junk = self.tmp / "junk"
        junk.write_bytes(b"nope")
        for bad in (junk, self.tmp / "missing", self.tmp):
            with self.subTest(bad), self.assertRaises(LoadError):
                Package(bad)

    def test_corrupt_entry(self):
        path = self.vsix({"a.js": "MARKER"})
        path.write_bytes(path.read_bytes().replace(b"MARKER", b"BROKEN"))
        with self.assertRaises(LoadError):
            self.load(path)

    def test_corrupt_manifest(self):
        path = self.tmp / "z.vsix"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("extension/package.json", '{"name": "' + "ab" * 500 + '"}')
        raw = bytearray(path.read_bytes())
        start = 30 + len("extension/package.json")
        raw[start:start + 6] = b"\xff" * 6
        path.write_bytes(raw)
        with self.assertRaises(LoadError):
            Package(path)

    def test_duplicate_entries_are_refused(self):
        path = self.vsix({"a.js": "1"})
        with warnings.catch_warnings(), zipfile.ZipFile(path, "a") as z:
            warnings.simplefilter("ignore")
            z.writestr("extension/a.js", "2")
        with self.assertRaises(LoadError):
            Package(path)

    def test_unrelated_manifest_json(self):
        path = self.tmp / "both"
        path.mkdir()
        (path / "package.json").write_text('{"name": "a", "publisher": "p"}')
        (path / "manifest.json").write_text('{"main.js": "main.123.js"}')
        self.assertEqual(self.load(path)["id"], "p.a")

    def test_directory_matches_archive(self):
        path = self.vsix({"lib/a.js": "fetch('https://a.dev')"})
        with zipfile.ZipFile(path) as z:
            z.extractall(self.tmp / "x")
        self.assertEqual(self.load(path), self.load(self.tmp / "x" / "extension"))


class Cli(Case):
    def test_exit_codes_and_json(self):
        a, b = self.vsix(), self.vsix({"a.js": "fetch(u)"})
        c = self.vsix({"a.js": 'require("child_process")'})
        self.assertEqual(self.run_cli("compare", a, a)[0], 0)
        self.assertEqual(self.run_cli("compare", a, b)[0], 1)
        code, out, _ = self.run_cli("compare", "--json", a, c)
        self.assertEqual((code, json.loads(out)["verdict"]), (2, "review"))
        self.assertEqual(self.run_cli("compare", "--fail-on", "review", a, b)[0], 0)
        self.assertEqual(self.run_cli("compare", "--fail-on", "never", a, c)[0], 0)
        self.assertEqual(self.run_cli("compare", a, "missing")[0], 3)
        self.assertEqual(self.run_cli("bogus")[0], 3)
        self.assertEqual(self.run_cli("compare", a, self.crx())[0], 3)

    def test_legacy_console_encoding(self):
        env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
        result = subprocess.run([sys.executable, "-m", "extdiff", "compare", self.vsix(), self.vsix(name="\u4e3b")],
                                capture_output=True, env=env)
        self.assertEqual((result.returncode, result.stderr), (1, b""))

    def test_terminal_escapes_are_neutralised(self):
        _, out, _ = self.run_cli("compare", self.vsix(), self.vsix(publisher="\x1b[2Jx\n::error::y"))
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\n::", out)


class Scan(Case):
    def install(self, folder, code, version):
        path = self.tmp / "ext" / folder
        path.mkdir(parents=True, exist_ok=True)
        (path / "package.json").write_text(json.dumps({"name": "d", "publisher": "p", "version": version}))
        (path / "a.js").write_text(code)

    def scan(self, *extra):
        code, out, _ = self.run_cli("scan", "--json", "--dir", self.tmp / "ext", "--state", self.tmp / "s.json", *extra)
        return code, [(e["status"], e.get("verdict")) for e in json.loads(out)["extensions"]]

    def test_changes_persist_until_accepted(self):
        self.install("d", "1", "1")
        self.assertEqual(self.scan(), (0, [("new", "info")]))
        self.assertEqual(self.scan(), (0, [("unchanged", "info")]))
        self.install("d", 'require("child_process")', "2")
        for args in ((), (), ("--accept",)):
            self.assertEqual(self.scan(*args), (2, [("changed", "review")]))
        self.assertEqual(self.scan(), (0, [("unchanged", "info")]))

    def test_superseded_versions_are_ignored(self):
        self.install("d-1", "1", "1")
        self.install("d-2", "2", "2")
        self.assertEqual(len(self.scan()[1]), 1)
        (self.tmp / "ext" / ".obsolete").write_text('{"d-1": true}')
        self.assertEqual(len(self.scan()[1]), 1)
        (self.tmp / "ext" / ".obsolete").unlink()
        (self.tmp / "ext" / "extensions.json").write_text('[{"relativeLocation": "d-2"}]')
        self.assertEqual(len(self.scan()[1]), 1)

    def test_side_by_side_versions_do_not_flap(self):
        self.install("d-1.10.0", "1", "1.10.0")
        self.install("d-1.9.0", 'require("child_process")', "1.9.0")
        self.assertEqual(self.scan(), (0, [("new", "info")]))
        self.assertEqual(self.scan(), (0, [("unchanged", "info")]))

    def test_one_broken_extension_does_not_stop_the_scan(self):
        self.install("a", "1", "1")
        self.install("b", "1", "1")
        (self.tmp / "ext" / "a" / "package.json").write_text("{")
        self.assertEqual(self.scan(), (3, [("error", None), ("new", "info")]))

    def test_damaged_baseline_entry(self):
        self.install("d", "1", "1")
        root = str((self.tmp / "ext").resolve())
        for saved in ({root: {"p.d": {"schema": profile.SCHEMA}}}, {root: []}):
            (self.tmp / "s.json").write_text(json.dumps(saved))
            code, _, err = self.run_cli("scan", "--dir", self.tmp / "ext", "--state", self.tmp / "s.json")
            self.assertEqual(code, 3, err)

    def test_corrupt_baseline_is_an_error(self):
        self.install("d", "1", "1")
        (self.tmp / "s.json").write_text("{")
        code, _, err = self.run_cli("scan", "--dir", self.tmp / "ext", "--state", self.tmp / "s.json")
        self.assertEqual(code, 3)
        self.assertIn("cannot read baseline", err)


if __name__ == "__main__":
    unittest.main()
