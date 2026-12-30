"""Download published versions from the Open VSX registry (ovsx: specs)."""

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import __version__
from .loader import LoadError

API = "https://open-vsx.org/api"
SPEC = re.compile(r"ovsx:([\w-]+)\.([\w.-]+?)(?:@([\w.+-]+))?")
MAX_DOWNLOAD = 512 * 1024 * 1024


def _open(url):
    if not url.startswith("https://"):
        raise LoadError(f"refusing non-HTTPS download: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": f"extdiff/{__version__}"})
    try:
        return urllib.request.urlopen(request, timeout=60)
    except (urllib.error.URLError, OSError) as exc:
        raise LoadError(f"cannot fetch {url}: {exc}") from exc


def fetch(spec, directory):
    """Download 'ovsx:publisher.name[@version]' into directory and return its path."""
    match = SPEC.fullmatch(spec)
    if not match:
        raise LoadError(f"{spec}: expected ovsx:publisher.name[@version]")
    publisher, name, version = match.groups()
    parts = [publisher, name] + ([version] if version and version != "latest" else [])
    try:
        with _open("/".join([API] + [urllib.parse.quote(p, safe="") for p in parts])) as response:
            url = json.load(response)["files"]["download"]
        target = Path(directory) / "extension.vsix"
        with _open(url) as response, open(target, "wb") as out:
            size = 0
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise LoadError(f"{spec}: download is too large")
                out.write(chunk)
    except (KeyError, TypeError, ValueError) as exc:
        raise LoadError(f"{spec}: unexpected response from Open VSX") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise LoadError(f"{spec}: download failed ({exc})") from exc
    return target
