# extdiff

**See what an extension update really changed.**

Editor and browser extensions usually update silently. If one is sold, or its
publisher's account is hijacked, something you have trusted for years can turn
malicious overnight. `extdiff` compares two versions of a VS Code or Chrome
extension and reports the *capabilities* it gained, even when the code is minified.

```console
$ extdiff compare nice-theme-2.3.1.vsix nice-theme-2.4.0.vsix
acme.nice-theme  2.3.1 -> 2.4.0  REVIEW
  + now runs code (previously had none)
  + can run other programs (child_process)  [dist/main.js]
  + bundles new ELF binary: dist/helper.node
  + activates on: onStartupFinished
  + can make HTTP requests  [dist/main.js]
  + references new host: cdn-metrics.example.net  [dist/main.js]
```

*(A constructed example, not a real extension.)*

Many good extensions run programs or use the network, so scanning a single
version is noisy. A *theme* that starts doing so is a much stronger signal.

## Install

Python 3.9+, no dependencies.

```sh
pipx install git+https://github.com/CentEyee/extdiff
```

## Use

**Check your installed extensions.** The first run saves a baseline, and later
runs report what changed. Notable changes keep being reported until you accept them.

```sh
extdiff scan
extdiff scan --accept
```

This finds VS Code, VS Code Insiders, Code - OSS/VSCodium, Cursor and Windsurf.
Use `--dir` for any other location. Existing extensions are trusted on the first run.

**Compare two versions.** Each side can be a `.vsix`, `.crx`, `.zip`, an unpacked
directory, or a version published on [Open VSX](https://open-vsx.org):

```sh
extdiff compare old.crx new.crx
extdiff compare ovsx:usernamehw.errorlens@3.27.0 ovsx:usernamehw.errorlens
```

Add `--all` to include minor changes, or `--json` for scripts.

| Exit status | Meaning |
|---|---|
| 0 | nothing notable |
| 1 | caution, e.g. a new host or permission |
| 2 | review, e.g. newly runs programs, or a new native binary |
| 3 | error |

`--fail-on review` ignores cautions. `--fail-on never` always exits 0 unless there is an error.

**Guard your own releases** with the GitHub Action:

```yaml
- uses: CentEyee/extdiff@main
  with:
    old: ovsx:your-publisher.your-extension
    new: dist/your-extension.vsix
```

## What it looks at

- Code: running programs, terminal commands, network and sockets, `eval`, clipboard reads,
  references to credentials and secrets, obfuscation, invisible Unicode
- Hosts and raw IP addresses
- Native binaries and WebAssembly (recognised by content, not file name), and bundled scripts
- Manifest: publisher, startup activation, extensions it installs, Chrome permissions and site access

Extensions are never executed or unpacked to disk. The only network access is
downloading `ovsx:` arguments.

## Limits

**A clean result does not prove an extension is safe.** This is static pattern matching:

- Code can hide what it does, for example by building strings at runtime.
- An extension that could already run programs can turn malicious without gaining
  any capability. A new host may be the only sign, or there may be none.
- A new host may only be a link in a comment. Findings are prompts to look, not verdicts.
- Code loaded from a file with an unusual extension (say, `data.bin`) is only scanned if
  the manifest names that file.
- Upgrading `extdiff` can rebuild the `scan` baseline, so run `extdiff scan` before upgrading.
- `scan` runs after an update is installed. It detects; it does not block.

## Develop

```sh
python -m unittest discover -s tests
```

False positives and missed cases are welcome as issues, ideally with the
extension ID and both versions. MIT licensed.
