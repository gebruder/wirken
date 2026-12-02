#!/usr/bin/env python3
"""Tests for check-security-heading.py's CHANGELOG reading."""

import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-security-heading.py"
spec = importlib.util.spec_from_loader("check_security_heading", loader=None)
module = importlib.util.module_from_spec(spec)
module.__file__ = str(SCRIPT)
exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), module.__dict__)

BEFORE_BUMP = """# Changelog

## [Unreleased]

### Added

- a thing.

## [2.4.0] - 2026-10-21

### Security

- an old fix.
"""

AFTER_BUMP = """# Changelog

## [Unreleased]

## [2.5.0] - 2026-10-23

### Fixed

- a thing.

## [2.4.0] - 2026-10-21

### Security

- an old fix.
"""


class ReleaseSection(unittest.TestCase):
    def test_unreleased_is_the_release_section_before_the_bump(self):
        name, body = module.release_section(BEFORE_BUMP)
        self.assertEqual(name, "Unreleased")
        self.assertIn("- a thing.", body)
        self.assertFalse(module.has_security(body))

    def test_the_new_version_is_the_release_section_after_the_bump(self):
        name, body = module.release_section(AFTER_BUMP)
        self.assertEqual(name, "2.5.0")
        self.assertFalse(module.has_security(body), "the previous release's heading does not count")

    def test_a_security_heading_is_an_exact_line(self):
        self.assertTrue(module.has_security("### Security\n\n- x"))
        self.assertTrue(module.has_security("  ### Security  "))
        self.assertFalse(module.has_security("### Security fixes"))
        self.assertFalse(module.has_security("Security"))

    def test_an_empty_changelog_has_no_release_section(self):
        self.assertEqual(module.release_section("# Changelog\n\n## [Unreleased]\n"), (None, ""))


class DenyOutput(unittest.TestCase):
    YANKED = (
        '{"fields":{"code":"yanked","message":"detected yanked crate"},"type":"diagnostic"}\n'
        '{"fields":{"advisories":{"errors":1,"helps":0,"notes":0,"warnings":0}},"type":"summary"}\n'
    )

    def test_a_yanked_crate_is_an_answer_with_no_advisory(self):
        self.assertEqual(module.read_deny_output(self.YANKED), (set(), True))

    def test_an_advisory_is_read_by_its_id(self):
        out = (
            '{"fields":{"code":"vulnerability","advisory":{"id":"RUSTSEC-2026-0001"}},'
            '"type":"diagnostic"}\n' + self.YANKED
        )
        self.assertEqual(module.read_deny_output(out), ({"RUSTSEC-2026-0001"}, True))

    def test_output_with_no_summary_did_not_answer(self):
        self.assertEqual(module.read_deny_output("error: failed to load Cargo.lock\n"), (set(), False))


class Verdict(unittest.TestCase):
    def test_a_closed_advisory_with_no_security_heading_fails(self):
        status, line = module.verdict("v2.4.0", ["RUSTSEC-2026-0001"], AFTER_BUMP)
        self.assertEqual(status, 1)
        self.assertIn("RUSTSEC-2026-0001", line)
        self.assertIn("[2.5.0]", line)

    def test_a_closed_advisory_with_a_security_heading_passes(self):
        changelog = AFTER_BUMP.replace("### Fixed", "### Security", 1)
        self.assertEqual(module.verdict("v2.4.0", ["RUSTSEC-2026-0001"], changelog)[0], 0)

    def test_nothing_closed_needs_no_heading(self):
        self.assertEqual(module.verdict("v2.4.0", [], AFTER_BUMP)[0], 0)

    def test_only_the_release_sections_heading_counts(self):
        # 2.4.0's `### Security` is the previous release's.
        self.assertEqual(module.verdict("v2.4.0", ["RUSTSEC-2026-0001"], BEFORE_BUMP)[0], 1)


class AdvisoryIds(unittest.TestCase):
    """`advisory_ids` against cargo-deny runs that end each way."""

    SUMMARY = '{"fields":{"advisories":{"errors":1}},"type":"summary"}\n'
    ADVISORY = (
        '{"fields":{"code":"vulnerability","advisory":{"id":"RUSTSEC-2026-0001"}},'
        '"type":"diagnostic"}\n'
    )

    def run_deny(self, returncode, stdout, stderr=""):
        import subprocess
        import unittest.mock

        done = subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)
        with unittest.mock.patch.object(module.subprocess, "run", return_value=done):
            return module.advisory_ids("/tree")

    def test_a_run_that_reached_its_summary_answers(self):
        self.assertEqual(self.run_deny(1, self.ADVISORY + self.SUMMARY), {"RUSTSEC-2026-0001"})
        self.assertEqual(self.run_deny(0, self.SUMMARY), set())

    def test_a_crashed_run_is_refused(self):
        with self.assertRaises(SystemExit):
            self.run_deny(101, "", "thread 'main' panicked at src/lib.rs:1:1\n")

    def test_a_run_cut_short_after_an_advisory_is_refused(self):
        # An advisory printed and no summary: the check did not finish,
        # so the ids it named are not the whole answer.
        with self.assertRaises(SystemExit):
            self.run_deny(1, self.ADVISORY)


if __name__ == "__main__":
    unittest.main()
