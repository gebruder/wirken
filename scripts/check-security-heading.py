#!/usr/bin/env python3
"""Require a `### Security` heading when a release closes an advisory.

`releases.json` flags a release as carrying security fixes from one
signal: a `### Security` heading in its CHANGELOG section
(build-releases-json.py). A dependency bump that closes an advisory
without that heading ships a manifest telling every installed binary
there is nothing security-related to install. This check closes that
gap from the tool side.

It runs `cargo deny check advisories` at the previous tag and at HEAD.
The advisory ids reported at the tag and not now are the ones this
release closes. When that set is not empty, the release's CHANGELOG
section must carry `### Security`: `## [Unreleased]` before the version
bump, the new version's section after it, whichever is the first section
with an entry. A heading with no closed advisory is allowed; a fix in
this repository's own code counts too.

    scripts/check-security-heading.py [<previous-tag>]

With no argument the previous tag is `git describe --tags --abbrev=0
HEAD^`, as check-names.sh takes it. Exit 1 when the heading is missing,
2 when cargo-deny or git could not answer. Standard library only; needs
git and cargo-deny on the path.
"""

import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DENY = ["cargo", "deny", "-f", "json", "--all-features", "check", "advisories"]


def read_deny_output(text):
    """The advisory ids in cargo-deny's JSON output, and whether the check
    ran to its summary. A check that reports a yanked crate fails without
    an advisory id, and still answered."""
    ids = set()
    answered = False
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            diag = json.loads(line)
        except json.JSONDecodeError:
            continue
        if diag.get("type") == "summary":
            answered = True
        advisory = (diag.get("fields") or {}).get("advisory") or {}
        if "id" in advisory:
            ids.add(advisory["id"])
    return ids, answered


def advisory_ids(tree):
    """The advisory ids cargo-deny reports for the tree at `tree`."""
    run = subprocess.run(DENY, cwd=tree, capture_output=True, text=True)
    ids, answered = read_deny_output(run.stdout + run.stderr)
    # cargo-deny exits 1 when it reports anything and when it could not run
    # at all; only a run that reached its summary answered.
    if run.returncode != 0 and not answered:
        tail = (run.stderr or run.stdout).strip().splitlines()[-5:]
        sys.exit("cargo deny could not check %s:\n  %s" % (tree, "\n  ".join(tail)))
    return ids


def previous_tag():
    try:
        return subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0", "HEAD^"], cwd=ROOT, text=True
        ).strip()
    except subprocess.CalledProcessError as e:
        sys.exit("no previous tag reachable from HEAD^: %s" % e)


def release_section(text):
    """The first `## [...]` section with an entry, as (name, body)."""
    sections = []
    name, body = None, []
    for line in text.splitlines():
        m = re.match(r"^## \[([^\]]+)\]", line)
        if m:
            if name is not None:
                sections.append((name, "\n".join(body)))
            name, body = m.group(1), []
        elif name is not None:
            body.append(line)
    if name is not None:
        sections.append((name, "\n".join(body)))
    for n, b in sections:
        if any(l.startswith("- ") for l in b.splitlines()):
            return n, b
    return None, ""


def has_security(body):
    """The same rule build-releases-json.py applies."""
    return any(line.strip() == "### Security" for line in body.splitlines())


def closed_since(prev):
    with tempfile.TemporaryDirectory() as tmp:
        tree = pathlib.Path(tmp) / "prev"
        add = subprocess.run(
            ["git", "worktree", "add", "--detach", str(tree), prev],
            cwd=ROOT, capture_output=True, text=True,
        )
        if add.returncode != 0:
            sys.exit("git worktree add %s: %s" % (prev, add.stderr.strip()))
        try:
            before = advisory_ids(tree)
        finally:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(tree)],
                cwd=ROOT, capture_output=True,
            )
    now = advisory_ids(ROOT)
    return sorted(before - now)


def verdict(prev, closed, changelog):
    """The exit status and the line to print, for the advisories `closed`
    since `prev` and the CHANGELOG text `changelog`: 1 when an advisory
    was closed and the release section has no `### Security` heading."""
    name, body = release_section(changelog)
    if not closed:
        return 0, "check-security-heading: no advisory reported at %s is closed now; no heading required" % prev
    ids = ", ".join(closed)
    if has_security(body):
        return 0, "check-security-heading: %s closed since %s; `### Security` present in [%s]" % (ids, prev, name)
    return 1, (
        "check-security-heading: %s reported at %s and not now, but the [%s] section of "
        "CHANGELOG.md has no `### Security` heading. Add one naming them, so releases.json "
        "flags this release." % (ids, prev, name)
    )


def main():
    prev = sys.argv[1] if len(sys.argv) > 1 else previous_tag()
    status, line = verdict(prev, closed_since(prev), (ROOT / "CHANGELOG.md").read_text())
    print(line, file=sys.stderr if status else sys.stdout)
    return status


if __name__ == "__main__":
    sys.exit(main())
