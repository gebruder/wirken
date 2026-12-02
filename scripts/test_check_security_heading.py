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


if __name__ == "__main__":
    unittest.main()
