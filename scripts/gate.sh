#!/usr/bin/env bash
# The local gate: the checks CI runs on a push that a workstation can
# run, in one pass, once per push, on the tip about to be pushed.
#
#     scripts/gate.sh
#
# It covers every commit the push carries, upstream..HEAD, and whatever
# the working tree holds beyond them. Where each of those commits, and
# the working tree, touches documentation only, the compile and test
# steps are skipped and the checks that read documentation run. One
# file that is not documentation anywhere in the range runs every step.
# The first line printed says which, and why.
#
# Every step runs and reports its own exit status, and the gate exits
# non-zero if any step did. A step's output is kept in a log named on
# its line. The advisory step is first because it is the one that can
# turn red with no change to the tree: an advisory published since the
# last green run fails it against the lockfile already on main.
#
# The workspace is also checked for Windows, so a Unix-only API that
# reaches a Windows build fails here and not in the Windows Smoke
# workflow after the push. That step needs the x86_64-pc-windows-gnu
# target and the MinGW C compiler, and fails naming whichever is
# missing; it is never skipped.
#
# The fuzz crate is outside the workspace, so no step above compiles
# it. Its targets are checked here, so a change that no longer compiles
# under them fails before the push and not in the Fuzz job after it.
#
# On a workstation that keeps the Lyrik replay harness, every stored run
# is decided again with a release build of the tree and compared with the
# harness's baseline; a verdict change no judgement covers fails the step.
# Where the harness is absent, CI included, the step is skipped and says so.
#
# Not run here: the fuzzing itself, Miri, MSRV and the Windows-target
# clippy, which need toolchains this script does not install. CI runs
# them.
set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 2

# No incremental compilation: the gate builds the workspace several
# ways, each leaves its own incremental artifacts in target/, and cargo
# never removes them.
export CARGO_INCREMENTAL=0

CI=.github/workflows/ci.yml
# The advisory, ban, licence and source check, word for word as the
# Deny job runs it.
DENY=(cargo deny --log-level warn --manifest-path ./Cargo.toml --all-features check)
# The fuzz workspace shares deny.toml for advisories (all features,
# unsound denied, same exemptions), bans and sources; licenses are
# omitted because libfuzzer-sys carries NCSA and wirken-fuzz is not
# published.
DENY_FUZZ=(cargo deny --log-level warn --manifest-path ./fuzz/Cargo.toml --config ./deny.toml --all-features check advisories bans sources)

logs=$(mktemp -d "${TMPDIR:-/tmp}/wirken-gate.XXXXXX")
failed=0

step() {
	local name=$1
	shift
	local log="$logs/$name.log"
	"$@" >"$log" 2>&1
	local rc=$?
	printf '%-8s exit %d  %s\n' "$name" "$rc" "$log"
	[ "$rc" -eq 0 ] || failed=1
}

# The command above is CI's or this gate checks something else. Read
# out of the workflow on every run, so the two cannot drift apart.
same_as_ci() {
	grep -qF -- "run: ${DENY[*]}" "$CI" || {
		echo "the Deny job in $CI does not run: ${DENY[*]}"
		return 1
	}
	grep -qF -- "run: ${DENY_FUZZ[*]}" "$CI" || {
		echo "the Deny job in $CI does not run: ${DENY_FUZZ[*]}"
		return 1
	}
	local pinned have
	pinned=$(sed -n 's/^ *VERSION=\([0-9.]*\)$/\1/p' "$CI" | head -1)
	have=$(cargo deny --version 2>/dev/null | awk '{print $2}')
	[ -n "$have" ] || {
		echo "cargo-deny is not installed; CI pins $pinned"
		return 1
	}
	[ "$have" = "$pinned" ] || {
		echo "cargo-deny $have is installed and CI pins $pinned"
		return 1
	}
}

# The workspace compiled for Windows, warnings refused, as the Windows
# Smoke workflow's "Check workspace" step compiles it. That step runs
# on a Windows host for the MSVC target; this one cross-checks for the
# GNU target, which sees the same `cfg(windows)` and `cfg(unix)` code.
# --all-targets, as there: test code is compiled for Windows too.
WINDOWS_TARGET=x86_64-pc-windows-gnu
windows_check() {
	rustup target list --installed 2>/dev/null | grep -qxF "$WINDOWS_TARGET" || {
		echo "the $WINDOWS_TARGET target is not installed: rustup target add $WINDOWS_TARGET"
		return 1
	}
	command -v x86_64-w64-mingw32-gcc >/dev/null || {
		echo "x86_64-w64-mingw32-gcc is not installed: apt-get install gcc-mingw-w64-x86-64"
		return 1
	}
	RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --target "$WINDOWS_TARGET"
}

# Every fuzz target compiled, on the toolchain the workspace is built
# with: `cargo fuzz` needs nightly to run a target, not to type-check
# one. --locked, so a fuzz/Cargo.lock the change left behind fails too.
fuzz_check() {
	cargo check --manifest-path fuzz/Cargo.toml --bins --locked
}

# The Lyrik regression compare: the harness's gate-compare.sh, given a
# release build of this tree, replays every stored run, compares the result
# with its baseline, and fails while a verdict change has no judgement.
REGRESS_DIR=${WIRKEN_REGRESS_DIR:-$HOME/code/analysis/hof-bench/regress}
regress_compare() {
	cargo build --release -p wirken-cli || return 1
	"$REGRESS_DIR/gate-compare.sh" "${CARGO_TARGET_DIR:-target}/release/wirken"
}

# Documentation: a Markdown file at the root or under docs/ that no
# crate compiles in. An `include_str!` makes a file source.
compiled_in() {
	grep -rhoE 'include_str!\("[^"]+"\)' crates |
		sed -E 's/^include_str!\("//; s/"\)$//; s#^(\.\./)+##' | sort -u
}

is_doc() {
	case $1 in
	docs/*.md | docs/*/*.md) ;;
	*/*) return 1 ;;
	*.md) ;;
	*) return 1 ;;
	esac
	! grep -qxF -- "$1" <<<"$compiled"
}

# Every file a commit in the push touches, commit by commit and not as
# the net diff, and every file the working tree changes.
files_in_push() {
	git log --format= --name-only "$1..HEAD"
	git status --porcelain --untracked-files=all | sed -E 's/^.. //; s/^.* -> //'
}

# Sets `path` to docs or full and `why` to the reason.
choose_path() {
	local upstream files f
	path=full
	upstream=$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null) || {
		why="this branch has no upstream to measure the push against"
		return
	}
	compiled=$(compiled_in)
	files=$(files_in_push "$upstream" | sed '/^$/d' | sort -u)
	if [ -z "$files" ]; then
		why="nothing differs from $upstream"
		return
	fi
	while IFS= read -r f; do
		if ! is_doc "$f"; then
			why="$f is not documentation"
			return
		fi
	done <<<"$files"
	path=docs
	why="every file changed since $upstream is documentation ($(wc -l <<<"$files") files)"
}

started=$SECONDS
choose_path
if [ "$path" = docs ]; then
	echo "gate: documentation checks only: $why"
else
	echo "gate: every step: $why"
	step deny-ci same_as_ci
	step deny "${DENY[@]}"
	step deny-fuzz "${DENY_FUZZ[@]}"
	step fmt cargo fmt --check
	step clippy cargo clippy --workspace --all-targets -- -D warnings
	step unsafe cargo clippy --workspace --all-targets -- -D clippy::undocumented_unsafe_blocks
	step test cargo test --workspace
	step windows windows_check
	step fuzz fuzz_check
	if [ -x "$REGRESS_DIR/gate-compare.sh" ]; then
		step regress regress_compare
	else
		printf '%-8s skipped: no regression harness at %s\n' regress "$REGRESS_DIR"
	fi
fi
step lints python3 -W error::ResourceWarning scripts/source_lints.py
step names scripts/check-names.sh
step hooks scripts/git-hooks/test-commit-msg.sh
for t in scripts/test_*.py; do
	step "$(basename "$t" .py)" python3 -W error::ResourceWarning "$t"
done

elapsed=$((SECONDS - started))
if [ "$failed" -ne 0 ]; then
	echo "gate: failed in ${elapsed}s"
	exit 1
fi
echo "gate: passed in ${elapsed}s"
