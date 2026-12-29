# Updating Wirken

`wirken update` checks for, installs and rolls back signed Wirken releases.
It runs only when the operator asks. Nothing checks for updates on a timer,
in the background or at gateway start.

```bash
wirken update --check                 # report; changes nothing
wirken update                         # install the latest release
wirken update --to 2.5.1              # install this release
wirken update --to 2.2.0 --allow-downgrade
wirken update --rollback              # restore the binary the last update replaced
wirken status                         # this binary's version and build; no network
```

`wirken update` is for Linux and macOS release binaries. It refuses on
Windows, and it refuses a binary built from source; see
[What it does not do](#what-it-does-not-do).

## The release manifest

Each release from 2.3.0 on publishes `releases.json` and its signature,
`releases.json.sig`, beside the binaries. The manifest is cumulative: it
lists every release from 1.0.1 on that has a `## [version] - date` CHANGELOG
section and published checksums (`scripts/build-releases-json.py`; the
0.x and 1.0.0 headings are not in that form and are left out), newest first,
with the date it was issued,
whether it carries security fixes, a one-line summary, and the sha256 of
each release artifact. A release is marked as a security release when its
CHANGELOG section has a `### Security` heading, unless what the heading covers
is in no release binary. The manifest as a whole
carries an `issued_at` timestamp.

The signature is an SSH signature under the namespace
`wirken-release-manifest`, made by the release key in [KEYS](../KEYS). The
binary verifies it in process against the release keys compiled into it.
There is no runtime override for those keys: not a flag, not a config file,
not an environment variable. A manifest signed by any other key is refused,
and nothing in a manifest is read before its signature verifies.
[signing.md](signing.md#release-signing) covers the key itself.

Releases before 2.3.0 publish no manifest, so `--check` against them fails
with a message saying so. The first manifest, published with 2.3.0, lists
the earlier releases too, back to 1.0.1.

## wirken update --check

Fetches `releases.json` and `releases.json.sig`, verifies them, and
reports:

- the installed version and target;
- the latest release and the date it was issued;
- when the manifest was issued, where it came from, and the fingerprint of
  the key that signed it;
- whether any release newer than the installed one carries security fixes,
  and which;
- every release newer than the installed one, with its summary, marked
  when it carries security fixes;
- when a release newer than the installed one is the latest and publishes
  no binary for this target, that it does not (`CheckReport::render`,
  `crates/cli/src/commands/update/mod.rs`; with nothing newer it prints
  `Up to date.` and stops).

`--check` downloads no binary and changes nothing installed. The one file
it can write is the freeze record, and only when the manifest it fetched
was issued later than the one recorded: then `issued_at` and
`key_fingerprint` in `<data_dir>/update/manifest-state.json` are replaced,
and otherwise the file is left byte for byte as it was
(`check_and_record_freshness`, `crates/cli/src/commands/update/manifest.rs`;
see [Freeze protection](#freeze-protection) for why a check records). It
does not need a terminal and does not check for a running gateway, so it
can run from a script or a cron job the operator sets up. Like every form
of `wirken update` it refuses inside a Wirken `exec` before fetching
anything (see [Inside an exec](#inside-an-exec)).

## wirken update

Installs the latest release, or the one `--to` names. In order, it:

1. Refuses inside a Wirken `exec` (see [Inside an exec](#inside-an-exec)).
2. Refuses unless stdin is a terminal.
3. Refuses while a gateway answers on `gateway.sock`. With a service unit
   installed by `wirken setup --install-service`, the message names its stop
   command (`systemctl --user stop wirken.service` or
   `launchctl unload <plist>`); otherwise it says to stop the gateway.
   Every Wirken process is the one `wirken` file, and the gateway starts its
   adapters from it, so it is not replaced under a running gateway. A
   socket left by a gateway that crashed does not answer and does not
   block.
4. Fetches and verifies the manifest, as `--check` does, and applies
   freeze protection.
5. Refuses unless the running binary is a release binary: its sha256 must
   be the one the manifest lists for its own version and target. A binary
   built from source, or one changed since it was installed, is refused.
6. Chooses the release. One older than the installed version is refused
   unless `--allow-downgrade` is given. When the chosen release is the
   installed one, it says so and stops.
7. Prints the `--check` report, the move from the installed version to
   the chosen one and, for a downgrade, every release it leaves behind with
   its summary, then asks the operator to type the version to install.
   Anything else stops with nothing changed.
8. Downloads the binary for this target and refuses it unless its sha256
   is the manifest's.
9. Keeps the running binary beside it as `wirken.prev`, with a record of
   its version, sha256 and the manifest key that checked it in
   `wirken.prev.json`, then renames the new file over `wirken`. Both files
   are written in the binary's own directory, so the swap is a rename on
   one filesystem: the path holds either the old binary or the new one,
   never a partial file.
10. Records a `binary_installed` row on the `gateway-install` audit lane
    and writes a chain head after it (see [Audit](#audit)).

Start the gateway again afterwards; the command prints how.

## wirken update --rollback

Restores `wirken.prev`. It passes the same exec, terminal and gateway
checks as an install, then refuses unless `wirken.prev` still has the
sha256 recorded in `wirken.prev.json`. It asks the operator to type
`rollback`, then swaps the two files: the restored binary takes the path
`wirken`, and the one it replaced becomes the new `wirken.prev`, so a
second rollback undoes the first. Rollback needs no network. It records a
`binary_installed` row with `rollback: true`.

Only one previous binary is kept. An update replaces `wirken.prev`.

## Freeze protection

A signed manifest stays validly signed forever. Without a check, someone
able to answer the fetch could serve an old, genuinely signed manifest that
predates a security release and so hide it.

Each install keeps the `issued_at` of the newest manifest it has verified,
with the signing key's fingerprint, in
`<data_dir>/update/manifest-state.json`. A manifest issued earlier than
that is refused. A newer one replaces the record. A record that is present
but does not parse, or cannot be read, refuses rather than starting over;
remove it only knowing why it is damaged. A record that is absent is
treated as no record, so a deleted file starts the protection over at the
next manifest fetched (`check_and_record_freshness`,
`crates/cli/src/commands/update/manifest.rs`).

`--check` records as well as an install, because it is the form that runs
unattended: an operator's cron job is the path most likely to see a newer
manifest first, and the baseline it records is what a later install is
held to. The write is monotonic, a later `issued_at` replacing an earlier
one, so a source that can answer `--check` can only tighten what an
install will accept, never loosen it.

Freeze protection holds a manifest to the newest one this install has
seen. It cannot tell this install about a release published after the
newest manifest it can fetch: a source that keeps serving the last
manifest the install saw is not detected.

## Mirrors

By default release files come from GitHub, fetched with `curl`, which
`wirken update` needs on the path. From GitHub every hop is HTTPS: the
manifest and its signature come from the `releases/latest/download/` URL
and a binary from its release's `releases/download/` URL, both of which
redirect to GitHub's asset host; curl follows at most five redirects
(`Source::transport_args`, `crates/cli/src/commands/update/fetch.rs`) and
is run with `--proto =https --proto-redir =https`, so a redirect to plain
http fails. Nothing fetched is trusted on its own: the manifest must verify
against the compiled-in release keys, and the binary must match the
sha256 the signed manifest carries.

To fetch from a mirror instead, name it in `<data_dir>/update.json`:

```json
{ "mirror": "https://mirror.example.internal/wirken/" }
```

A mirror is fetched exactly as named and may not redirect: a redirect is
an error, not followed, so with a mirror set nothing is sent anywhere else.
A mirror serves the same files under this layout:

```
<base>/releases.json
<base>/releases.json.sig
<base>/v<version>/wirken-<target>
```

`--base-url` picks a source for one run. It must be on a loopback address
(for a mirror on the same host) or be the mirror `update.json` names; any
other URL is refused, so a command line cannot point an update at an
arbitrary host. A base URL may be http or https, and may not carry
credentials or a query.

A mirror changes where files come from, not what is trusted. The manifest
must still verify against the compiled-in keys, freeze protection still
applies, and each binary must still match the manifest's sha256. A mirror
can withhold a release; it cannot substitute one.

## Audit

Every install and rollback appends a `binary_installed` row to the
`gateway-install` lane of the audit log and then writes a chain head for
the lane. The head is best effort: when it cannot be written, or when the
audit signing key could not be loaded and the log opened unsigned, the row
stays in the unsigned tail, a warning says so, and the command still
succeeds (`seal_operator_lane` and `open_signed_session_log`,
`crates/cli/src/commands/mod.rs`). The row carries `from_version`, `to_version`,
`binary_sha256`, `target`, `verifying_key` (the fingerprint of the release
key whose manifest checked the sha256) and `rollback`. It is forwarded by
default; see [audit-cli.md](audit-cli.md).

The row is written after the swap, so it records what happened rather
than what was about to. When the swap succeeds and the row cannot be
written, the command fails and says so.

What a row proves: the operator ran `wirken update` or `--rollback` at
that point in the chain, and at the time the installed bytes had that
sha256, checked against a manifest signed by that key. What it does not
prove: that the file is still those bytes. Wirken runs at the operator's
UID and so can anyone else at that UID; the file can be replaced by other
means, and that leaves no row.

A rollback row's `verifying_key` is the one recorded when the restored
binary was kept. A binary kept by a rollback was not checked against a
manifest at that moment, so rolling back a rollback records none.

A refused invocation under the exec marker writes an `update_refused` row
to the same lane, carrying `invocation` and `reason`, written and sealed
by `record_on` as an install row is (`refuse_inside_exec`,
`crates/cli/src/commands/update/mod.rs`). When the log cannot be opened
the refusal still stands and a warning says the row was not written.

Every binary also names its build on the chain: the `gateway.start` row's
detail and each session's opening chain head carry the version, commit
and whether the tree was dirty. See [audit-cli.md](audit-cli.md).

## wirken status

Prints the version, the commit the binary was built from, whether the
tree was dirty, how old that commit is, the target and the binary's
path. It reads only what was compiled in and makes no network request.

The age comes from the commit's own timestamp, not a build clock, so the
build embeds no time of its own. The build takes `WIRKEN_BUILD_COMMIT_TIME`
when it is set, else `SOURCE_DATE_EPOCH`, else the commit's timestamp from
the repository (`crates/cli/build.rs`), and reports it as unknown when none
is available or the value taken is not a decimal.

## Inside an exec

`exec` sets `WIRKEN_EXEC` on every command it runs on the host, and every
form of `wirken update`, `--check`, an install and `--rollback`, refuses
when it is set, before it fetches, reads or writes anything
(`refuse_inside_exec`, `crates/cli/src/commands/update/mod.rs`). The
refusal is recorded on the `gateway-install` lane as an `update_refused`
row naming what was asked for (`check`, `install` or `rollback`) and the
reason `inside_exec`, sealed with a chain head like an install row and
forwarded by default (see [Audit](#audit)). A refusal is not an exit the
command keeps quiet about: the row is written whether or not the operator
ever sees the command's stderr. That stops a model from installing a
release, or advancing the freeze record, through an `exec` the operator
approved for something else. A sandboxed `exec` has no `wirken` binary to
run in the first place.

The marker is a guard, not the boundary. A command running at the
operator's UID can clear its own environment. What an `exec` may run at
all stays the operator's approval of each command; see
[permissions-and-identity.md](permissions-and-identity.md).

## What it does not do

- **Windows.** `wirken update` refuses there. Reinstall from the release
  page, as [windows.md](windows.md) describes.
- **Source builds.** A binary whose sha256 is not a release artifact is
  refused. Update one by rebuilding from source.
- **Provenance in the binary.** `wirken update` checks a binary's sha256
  against the signed manifest. It does not verify build provenance or
  attestations; [signing.md](signing.md#build-provenance) covers the
  provenance a release publishes and how to check it by hand.
- **Automatic checks.** Nothing runs without the operator asking.
- **Restarting the gateway.** The operator stops it before an update and
  starts it after.
