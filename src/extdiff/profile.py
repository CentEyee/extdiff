"""Reduce an extension to a small, comparable profile of what it can do.

Shipped JavaScript is usually minified, so diffing its text is useless. We
extract facts that survive minification instead: imported modules, contacted
hosts, permissions, binaries. A profile is plain JSON.
"""

import hashlib
import ipaddress
import itertools
import re

# Bump whenever extraction changes: old saved profiles are then not comparable.
SCHEMA = 2

JS_EXT = (".js", ".cjs", ".mjs", ".jsx", ".html", ".htm")
SCRIPT_EXT = (".sh", ".bash", ".ps1", ".bat", ".cmd", ".vbs", ".py")
MAX_EVIDENCE = 5


def _module(names):
    return re.compile(
        # Also matches bundler wrappers such as esbuild's __require("..."). The
        # repeat is bounded so hostile input cannot cause quadratic matching.
        r"""(?:require\w{0,20}\s*\(|\bimport\s*\(|\bfrom|\bimport)\s*["'`](?:node:)?(?:%s)["'`]""" % names
    )


# id -> (severity when newly added, description, pattern)
CAPABILITIES = {
    "process": (
        "review",
        "can run other programs (child_process)",
        # The name is distinctive enough to accept any call: minifiers rename require.
        re.compile(_module("child_process").pattern + r"""|\(\s*["'`](?:node:)?child_process["'`]\s*\)"""),
    ),
    "terminal": (
        "caution",
        "can run commands through an editor terminal or task",
        re.compile(r"\.\s*createTerminal\s*\(|\bnew\s+(?:[\w$]{1,50}\.){0,5}(?:Shell|Process)Execution\s*\("),
    ),
    "decoded-eval": (
        "review",
        "executes code decoded at runtime",
        re.compile(r"\b(?:eval|Function)\s*\(\s*(?:atob|unescape|Buffer\.from)\s*\("),
    ),
    "hidden-unicode": (
        "review",
        "contains a long run of invisible Unicode characters",
        re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{10}"),
    ),
    "obfuscated": (
        "review",
        "contains obfuscated code (_0x... identifiers)",
        re.compile(r"\b_0x[0-9a-f]{4,}\b"),
    ),
    "credentials": (
        "review",
        "references credential or wallet storage",
        re.compile(
            r"\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.git-credentials|\.gnupg\b"
            r"|[\"'`/]Login Data[\"'`]|nkbihfbeogaeaoehlefnkodbefgpgknn"
        ),
    ),
    "secret-env": (
        "review",
        "reads secrets from environment variables",
        re.compile(
            r"\benv(?:\.|\[[\"'])(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY"
            r"|OPENAI_API_KEY|ANTHROPIC_API_KEY|VSCE_PAT|OVSX_PAT)\b"
        ),
    ),
    "eval": (
        "caution",
        "evaluates code from strings (eval / new Function)",
        re.compile(r"(?<![.\w$])eval\s*\(|\(\s*0\s*,\s*eval\s*\)|\bnew\s+Function\s*\("),
    ),
    "vm": ("caution", "runs code through Node's vm module", _module("vm")),
    "network": (
        "caution",
        "can make HTTP requests",
        re.compile(_module("https?|http2|axios|node-fetch|undici").pattern
                   + r"|(?:(?<![.\w$])|\b(?:globalThis|window|self)\s*\.\s*)fetch\s*\(|\bnew\s+XMLHttpRequest\b"),
    ),
    "socket": (
        "caution",
        "can open raw sockets or WebSockets",
        re.compile(_module("net|tls|dgram|ws").pattern + r"|\bnew\s+WebSocket\s*\("),
    ),
    "clipboard": (
        "caution",
        "reads the clipboard",
        re.compile(r"\bclipboard\s*\.\s*read(?:Text)?\s*\("),
    ),
}

# Substrings without which a pattern cannot match. Searching for these first is
# far cheaper than running the pattern over megabytes of minified code.
REQUIRED = {
    "process": ("child_process",),
    "decoded-eval": ("atob", "unescape", "Buffer.from"),
    "obfuscated": ("_0x",),
    "credentials": (".ssh/", "id_rsa", "id_ed25519", ".aws/", ".git-credentials", ".gnupg", "Login Data", "nkbih"),
    "terminal": ("createTerminal", "Execution"),
    "secret-env": ("_TOKEN", "_KEY", "_PAT"),
    "eval": ("eval", "Function"),
    "vm": ("vm\"", "vm'", "vm`"),
    "clipboard": ("clipboard",),
}
MIN_OBFUSCATED = 20


def _has_capability(cap, text):
    pattern = CAPABILITIES[cap][2]
    if cap == "hidden-unicode" and text.isascii():
        return False
    if cap in REQUIRED and not any(literal in text for literal in REQUIRED[cap]):
        return False
    if cap == "obfuscated":
        return sum(1 for _ in itertools.islice(pattern.finditer(text), MIN_OBFUSCATED)) == MIN_OBFUSCATED
    return pattern.search(text) is not None


URL = re.compile(r"\b(?:https?|wss?)://(?:[^\s/@\"'`<>]{1,100}@)?([A-Za-z0-9.-]{3,253})", re.I)
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)")
# Stores add these to every package they publish, so they carry no information.
STORE_UPDATE_URLS = {
    "https://clients2.google.com/service/update2/crx",
    "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
}
# XML namespaces and documentation placeholders: identifiers, not endpoints.
IGNORED_HOSTS = {"www.w3.org", "json-schema.org", "example.com", "www.example.com", "example.org"}
ESCAPE = re.compile(r"\\x([2-7][0-9a-fA-F])|\\u00([2-7][0-9a-fA-F])|\\u\{0*([2-7][0-9a-fA-F])\}")
SAFE_UNESCAPED = re.compile(r"[\w:/.\-]")


def _unescape(text):
    r"""Undo \x63-style escapes so they cannot trivially hide module names."""

    def repl(match):
        char = chr(int(match.group(1) or match.group(2) or match.group(3), 16))
        return char if SAFE_UNESCAPED.fullmatch(char) else match.group(0)

    if "\\x" in text or "\\u" in text:
        text = ESCAPE.sub(repl, text)
    return text.replace("\\/", "/")


def binary_type(name, data):
    head = data[:4]
    if head == b"\x7fELF":
        return "ELF"
    if head[:2] == b"MZ":
        return "PE"
    if head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "Mach-O"
    # Universal Mach-O shares its magic with Java classes; the next word is a
    # small architecture count for one and a version number (>= 45) for the other.
    if head == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(data[4:8], "big") < 20:
        return "Mach-O"
    if head == b"\0asm":
        return "WebAssembly"
    return "native addon" if name.endswith(".node") else None


def hosts_in(text):
    found = set()
    for match in URL.finditer(text):
        host = match.group(1).lower().strip(".-")
        try:
            if ipaddress.ip_address(host).is_global:
                found.add(host)
            continue
        except ValueError:
            pass
        if host not in IGNORED_HOSTS and HOSTNAME.fullmatch(host):
            found.add(host)
    return found


def _dict(value):
    return value if isinstance(value, dict) else {}


def _strings(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return sorted(map(str, value))
    return sorted({v for v in value if isinstance(v, str)}) if isinstance(value, list) else []


def _vscode_manifest(m):
    scripts = _dict(m.get("scripts"))
    return {
        "publisher": str(m.get("publisher", "")),
        "activation": _strings(m.get("activationEvents")),
        "installs": sorted(set(_strings(m.get("extensionDependencies")) + _strings(m.get("extensionPack")))),
        "proposals": _strings(m.get("enabledApiProposals")),
        "hooks": sorted(f"{k}: {v}" for k, v in scripts.items() if k.startswith("vscode:uninstall")),
        "dependencies": _strings(m.get("dependencies")),
    }


def _is_host_pattern(value):
    return "://" in value or value == "<all_urls>"


def _chrome_manifest(m):
    declared = _strings(m.get("permissions"))
    optional = _strings(m.get("optional_permissions"))
    hosts = _strings(m.get("host_permissions")) + [p for p in declared if _is_host_pattern(p)]
    scripts = m.get("content_scripts")
    matches = [p for s in (scripts if isinstance(scripts, list) else []) for p in _strings(_dict(s).get("matches"))]
    csp = m.get("content_security_policy")
    return {
        "permissions": [p for p in declared if not _is_host_pattern(p)],
        "optional_permissions": sorted(set(optional + _strings(m.get("optional_host_permissions")))),
        "host_access": sorted(set(hosts + matches)),
        "externally_connectable": _strings(_dict(m.get("externally_connectable")).get("matches")),
        "csp": sorted(f"{k}: {v}" for k, v in csp.items()) if isinstance(csp, dict) else _strings(csp),
        "update_url": [u for u in _strings(m.get("update_url")) if u not in STORE_UPDATE_URLS],
    }


def _localized_name(pkg, name):
    """Resolve Chrome's __MSG_key__ names through the default locale."""
    match = re.fullmatch(r"__MSG_([\w@]+)__", name)
    messages = pkg.read_json(f"_locales/{pkg.manifest.get('default_locale')}/messages.json") if match else {}
    for key, entry in messages.items():
        if key.lower() == match.group(1).lower():
            return str(_dict(entry).get("message") or name)
    return name


def _entry_points(kind, m):
    """Files the manifest runs as code, which may not have a .js extension."""
    if kind == "vscode":
        entries = _strings(m.get("main")) + _strings(m.get("browser"))
        entries = [e.replace("\\", "/") for e in entries]
        entries = [e[2:] if e.startswith("./") else e for e in entries]
        return {e.lstrip("/") for e in entries}
    background = _dict(m.get("background"))
    entries = _strings(background.get("service_worker")) + _strings(background.get("scripts"))
    for script in m.get("content_scripts") if isinstance(m.get("content_scripts"), list) else []:
        entries += _strings(_dict(script).get("js"))
    return {e.lstrip("/") for e in entries}


def build(pkg):
    """Return the JSON-serialisable profile of a loaded Package."""
    m = pkg.manifest
    vscode = pkg.kind == "vscode"
    name = str(m.get("name", "unknown"))
    if not vscode:
        name = _localized_name(pkg, name)
    entry_points = _entry_points(pkg.kind, m)
    capabilities, hosts, binaries, scripts, unscanned = {}, {}, {}, {}, []
    has_js = False
    code_hash = hashlib.sha256()

    def note(table, key, path):
        files = table.setdefault(key, [])
        if len(files) < MAX_EVIDENCE and path not in files:
            files.append(path)

    for path, data, truncated in pkg.files():
        lower = path.lower()
        kind = binary_type(lower, data)
        is_js = lower.endswith(JS_EXT) or path in entry_points
        is_script = lower.endswith(SCRIPT_EXT)
        if kind:
            binaries[path] = {"type": kind, "sha256": hashlib.sha256(data).hexdigest()}
        elif is_js or is_script:
            digest = hashlib.sha256(data).hexdigest()
            code_hash.update(f"{path}\0{digest}\n".encode("utf-8", "surrogateescape"))
            text = data.decode("utf-8", errors="replace")
            if is_js:
                has_js = True
                text = _unescape(text)
                for cap in CAPABILITIES:
                    if _has_capability(cap, text):
                        note(capabilities, cap, path)
            else:
                scripts[path] = digest
            for host in hosts_in(text):
                note(hosts, host, path)
        if truncated:
            unscanned.append(path)

    return {
        "schema": SCHEMA,
        "kind": pkg.kind,
        "id": f"{m.get('publisher', 'unknown')}.{name}".lower() if vscode else name,
        "version": str(m.get("version", "?")),
        # Browser extensions can also run code from popups, options pages and so on.
        "has_code": bool(entry_points) if vscode else has_js,
        "manifest": _vscode_manifest(m) if vscode else _chrome_manifest(m),
        "capabilities": capabilities,
        "hosts": hosts,
        "binaries": binaries,
        "scripts": scripts,
        "unscanned": unscanned,
        "code_sha256": code_hash.hexdigest(),
    }
