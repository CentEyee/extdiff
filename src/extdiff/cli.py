"""Command line interface."""

import argparse
import json
import os
import sys
import tempfile

from . import __version__, openvsx, profile
from .diff import LEVELS, compare, verdict
from .loader import LoadError, Package
from .scan import default_roots, default_state_file, load_state, save_state, scan

EXIT_ERROR = 3
SYMBOL = {"added": "+", "removed": "-", "changed": "~"}
COLOR = {"review": "31", "caution": "33", "info": "2"}
TITLE = {"review": "REVIEW", "caution": "CAUTION", "info": "OK"}
MAX_PER_CATEGORY = 10

EPILOG = """\
exit status: 0 nothing notable, 1 caution, 2 review, 3 error
A clean result is not proof that an extension is safe."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def clean(text):
    """Extension-controlled text must not smuggle terminal escape sequences."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def painter(mode):
    enabled = mode == "always" or (mode == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ)
    return lambda text, level: f"\x1b[{COLOR[level]}m{text}\x1b[0m" if enabled else text


def print_findings(findings, paint, show_all):
    shown, hidden = {}, {}
    for f in findings:
        key = (f["severity"], f["category"], f["change"])
        if f["severity"] == "info" and not show_all:
            hidden["info"] = hidden.get("info", 0) + 1
            continue
        shown[key] = shown.get(key, 0) + 1
        if shown[key] > MAX_PER_CATEGORY and not show_all:
            hidden[key[1]] = hidden.get(key[1], 0) + 1
            continue
        line = clean(f"{SYMBOL[f['change']]} {f['message']}")
        # Paths already named in the message need no evidence suffix.
        where = f["files"][0] if f["files"] and f["files"][0] != f["value"] else ""
        more = f" (+{len(f['files']) - 1} more)" if len(f["files"]) > 1 else ""
        print(f"  {paint(line, f['severity'])}" + (f"  [{clean(where)}{more}]" if where else ""))
    if hidden:
        summary = ", ".join(f"{n} {name}" for name, n in hidden.items())
        print(paint(f"  ... not shown: {summary} (use --all)", "info"))


def print_header(name, old, new, level, paint):
    print(f"{clean(name)}  {clean(old)} -> {clean(new)}  {paint(TITLE[level], level)}")


def resolve(spec, tmp):
    if spec.startswith("ovsx:"):
        return openvsx.fetch(spec, tempfile.mkdtemp(dir=tmp))
    return spec


def load_profile(path):
    with Package(path) as pkg:
        return profile.build(pkg)


def cmd_compare(args):
    with tempfile.TemporaryDirectory(prefix="extdiff-") as tmp:
        old = load_profile(resolve(args.old, tmp))
        new = load_profile(resolve(args.new, tmp))
    if old["kind"] != new["kind"]:
        raise LoadError("cannot compare a VS Code extension with a browser extension")
    findings = compare(old, new)
    level = verdict(findings)
    if args.json:
        print(json.dumps({
            "schema": profile.SCHEMA, "id": new["id"], "old_version": old["version"],
            "new_version": new["version"], "verdict": level, "findings": findings,
        }, indent=2))
    else:
        paint = painter(args.color)
        print_header(new["id"], old["version"], new["version"], level, paint)
        print_findings(findings, paint, args.all)
    return level, False


def cmd_scan(args):
    roots = args.dir or default_roots()
    if not roots:
        raise LoadError("no VS Code extension directory found (use --dir)")
    for root in roots:
        if not os.path.isdir(root):
            raise LoadError(f"{root}: not a directory")
    state_file = args.state or default_state_file()
    state = load_state(state_file)
    first_run = not state
    results = scan(roots, state, args.accept)
    save_state(state_file, state)
    level = max((r.get("verdict", "info") for r in results), key=LEVELS.index, default="info")
    failed = [r for r in results if r["status"] == "error"]
    if args.json:
        print(json.dumps({"schema": profile.SCHEMA, "verdict": level, "extensions": results}, indent=2))
        return level, bool(failed)
    paint = painter(args.color)
    count = {}
    for r in results:
        count[r["status"]] = count.get(r["status"], 0) + 1
        if r["status"] == "changed":
            print_header(r["id"], r["old_version"], r["new_version"], r["verdict"], paint)
            print_findings(r["findings"], paint, args.all)
        elif r["status"] == "new" and not first_run:
            print(f"{clean(r['id'])}  {clean(r['new_version'])}  newly installed, added to the baseline")
    if count.get("rebaselined"):
        print("The baseline came from another extdiff version and was rebuilt; earlier changes were not checked.")
    for r in failed:
        print(f"extdiff: {clean(r['error'])}", file=sys.stderr)
    print(f"{len(results)} extensions: " + ", ".join(f"{n} {s}" for s, n in sorted(count.items())))
    if level != "info":
        print("Changes accepted." if args.accept else "Run `extdiff scan --accept` once you have reviewed these.")
    return level, bool(failed)


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="machine-readable output")
    common.add_argument("--all", action="store_true", help="show every change, including minor ones")
    common.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    common.add_argument("--fail-on", choices=("caution", "review", "never"), default="caution",
                        help="lowest verdict giving a non-zero exit status (default: caution)")

    parser = Parser(prog="extdiff", description="See what an extension update really changed.",
                    epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"extdiff {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("compare", parents=[common], help="compare two versions of an extension")
    p.add_argument("old", help=".vsix, .crx, .zip, directory, or ovsx:publisher.name@version")
    p.add_argument("new", help="same forms as OLD")
    p.set_defaults(run=cmd_compare)

    p = sub.add_parser("scan", parents=[common], help="check installed extensions for changes since last time")
    p.add_argument("--dir", action="append", help="extensions directory (repeatable; default: auto-detect)")
    p.add_argument("--state", help="baseline file (default: per-user state directory)")
    p.add_argument("--accept", action="store_true", help="accept the reported changes as the new baseline")
    p.set_defaults(run=cmd_scan)
    return parser


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        # Extension names may not be representable in a legacy console encoding.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        level, failed = args.run(args)
    except KeyboardInterrupt:
        return 130
    except (LoadError, OSError) as exc:
        print(f"extdiff: {clean(exc)}", file=sys.stderr)
        return EXIT_ERROR
    if failed:
        return EXIT_ERROR
    if args.fail_on == "never" or LEVELS.index(level) < LEVELS.index(args.fail_on):
        return 0
    return LEVELS.index(level)
