"""Compare two profiles and rank what changed."""

import ipaddress

from .profile import CAPABILITIES

LEVELS = ("info", "caution", "review")

STARTUP = {"*", "onStartupFinished"}
BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
RISKY_PERMISSIONS = {
    "cookies", "debugger", "desktopCapture", "history", "management", "nativeMessaging", "pageCapture",
    "privacy", "proxy", "scripting", "tabCapture", "userScripts", "webRequest", "webRequestBlocking",
    "clipboardRead", "declarativeNetRequestWithHostAccess", "browsingData",
}

# manifest field -> (severity when an entry is added, description)
MANIFEST_FIELDS = {
    "installs": ("review", "installs another extension"),
    "hooks": ("review", "runs a command on uninstall"),
    "proposals": ("caution", "uses a proposed VS Code API"),
    "dependencies": ("info", "declares npm dependency"),
    "activation": ("info", "activates on"),
    "permissions": ("caution", "requests permission"),
    "optional_permissions": ("caution", "may request permission"),
    "host_access": ("caution", "can access sites"),
    "externally_connectable": ("caution", "accepts messages from"),
    "csp": ("caution", "content security policy"),
    "update_url": ("review", "updates from"),
}


def _severity(field, value, default):
    if field == "activation" and value in STARTUP:
        return "caution"  # common in legitimate extensions
    if field == "permissions" and value in RISKY_PERMISSIONS:
        return "review"
    if field == "host_access" and value in BROAD_HOSTS:
        return "review"
    return default


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def compare(old, new):
    """Return findings, most severe first. Both arguments are profiles."""
    findings = []

    def add(severity, change, category, value, message, files=()):
        findings.append({
            "severity": severity, "change": change, "category": category,
            "value": value, "message": message, "files": list(files),
        })

    old_m, new_m = old["manifest"], new["manifest"]

    if old["id"] != new["id"]:
        add("caution", "changed", "id", new["id"], f"extension id changed: {old['id']} -> {new['id']}")
    if old_m.get("publisher") != new_m.get("publisher"):
        add("review", "changed", "publisher", new_m.get("publisher"),
            f"publisher changed: {old_m.get('publisher')} -> {new_m.get('publisher')}")
    if new["has_code"] and not old["has_code"]:
        add("review", "added", "code", True, "now runs code (previously had none)")
    if old["version"] == new["version"] and old["code_sha256"] != new["code_sha256"]:
        add("caution", "changed", "code", new["version"], "code changed without a version change")

    for field, (default, label) in MANIFEST_FIELDS.items():
        before, after = set(old_m.get(field, ())), set(new_m.get(field, ()))
        for value in sorted(after - before):
            add(_severity(field, value, default), "added", field, value, f"{label}: {value}")
        for value in sorted(before - after):
            add("info", "removed", field, value, f"{label}: {value}")

    for cap, (severity, label, _) in CAPABILITIES.items():
        if cap in new["capabilities"] and cap not in old["capabilities"]:
            add(severity, "added", "capability", cap, label, new["capabilities"][cap])
        elif cap in old["capabilities"] and cap not in new["capabilities"]:
            add("info", "removed", "capability", cap, label)

    for host in sorted(set(new["hosts"]) - set(old["hosts"])):
        if _is_ip(host):
            add("review", "added", "host", host, f"references a raw IP address: {host}", new["hosts"][host])
        else:
            add("caution", "added", "host", host, f"references new host: {host}", new["hosts"][host])
    for host in sorted(set(old["hosts"]) - set(new["hosts"])):
        add("info", "removed", "host", host, f"references host: {host}")

    # A binary that only moved is not a new binary.
    known = {b["sha256"] for b in old["binaries"].values()}
    for path, item in sorted(new["binaries"].items()):
        if item["sha256"] in known:
            continue
        if path in old["binaries"]:
            add("caution", "changed", "binary", path, f"{item['type']} binary changed: {path}", [path])
        else:
            severity = "caution" if item["type"] == "WebAssembly" else "review"
            add(severity, "added", "binary", path, f"bundles new {item['type']} binary: {path}", [path])
    for path in sorted(set(old["binaries"]) - set(new["binaries"])):
        add("info", "removed", "binary", path, f"bundles binary: {path}")

    known = set(old["scripts"].values())
    for path, digest in sorted(new["scripts"].items()):
        if digest not in known:
            if path in old["scripts"]:
                add("info", "changed", "script", path, f"script changed: {path}", [path])
            else:
                add("caution", "added", "script", path, f"bundles new script: {path}", [path])

    for path in new["unscanned"]:
        if path not in old["unscanned"]:
            add("caution", "added", "unscanned", path, f"file too large to scan fully: {path}", [path])

    findings.sort(key=lambda f: -LEVELS.index(f["severity"]))
    return findings


def verdict(findings):
    """The highest severity present; 'info' when nothing needs attention."""
    return max((f["severity"] for f in findings), key=LEVELS.index, default="info")
