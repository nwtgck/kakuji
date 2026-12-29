"""Offline tests for keeping the release and published Markdown in sync."""

from datetime import date
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from changelog_format import render_notes
from release_start import load_changelog_fragments, parse_changelog_fragment, prepare_changelog


NAME = "changes-20261229T110012.002Z-file-io-fixed.md"
ENTRY = "### Fixed\n\n- Preserve `<!--` in code.  \n  Continue the line.\n- Handle café."
INSTRUCTIONS = "<!-- changelog-unreleased:instructions\nKeep this here.\n-->"
HISTORY = """## [0.4.0] - 2026-12-28

- Original text.

[Unreleased]: <https://github.com/nwtgck/kakuji/compare/v0.4.0...develop> "Next"
[0.4.0]: https://github.com/nwtgck/kakuji/compare/v0.3.1...v0.4.0
"""


def fragment(name=NAME, content=ENTRY):
    return parse_changelog_fragment(path=Path(name), content=content)


def release(notes="", fragments=(), history=HISTORY, newline="\n"):
    log = f"# Changelog\n\n## [Unreleased]\n\n{INSTRUCTIONS}\n\n{notes}\n\n{history}"
    return prepare_changelog(content=log.replace("\n", newline), next_version="0.4.1",
                             release_date=date(2026, 12, 29), allow_empty=False, fragments=fragments)


class ChangelogTests(unittest.TestCase):
    def test_pending_entries_in_this_checkout(self):
        load_changelog_fragments(Path(__file__).resolve().parents[2] / "changelog-unreleased")

    def test_rejects_invalid_utc_timestamps_topics_and_categories(self):
        for old, new in [("1229", "0229"), ("T11", "T24"), (".002Z", ".02Z"),
                         ("file-io", "file--io"), ("file-io", "FS"), ("fixed", "changed")]:
            with self.subTest(value=new), self.assertRaises(SystemExit):
                fragment(NAME.replace(old, new))

    def test_requires_a_single_category_and_inline_bullets(self):
        for entry in ["\ufeff" + ENTRY, ENTRY.replace("\n", "\r"), ENTRY.replace("\n\n", "\n"),
                      "### Fixed\n\n- ", ENTRY + "\n### Added\n\n- A.", ENTRY + "\n  - Nested",
                      ENTRY + "\n\n  Paragraph", ENTRY + "\n  <!-- hidden -->",
                      ENTRY + "\n  ~~~", ENTRY + "\n  [link]: https://example.com"]:
            with self.subTest(entry=entry), self.assertRaises(SystemExit):
                fragment(content=entry)

    def test_accepts_only_regular_files_in_a_real_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            entry = root / NAME
            entry.mkdir()
            with self.assertRaises(SystemExit):
                load_changelog_fragments(root)
            entry.rmdir()
            target = root / "AGENTS.md"
            target.write_bytes(ENTRY.encode())
            entry.symlink_to(target)
            with self.assertRaises(SystemExit):
                load_changelog_fragments(root)
            entry.unlink()
            (root / "linked").symlink_to(root, target_is_directory=True)
            with self.assertRaises(SystemExit):
                load_changelog_fragments(root / "linked")

    def test_orders_categories_then_topics_and_preserves_written_bullets(self):
        added = fragment(NAME.replace("fixed", "added"), "### Added\n\n- Feature.")
        same_time = fragment(NAME.replace("file-io", "z"), "### Fixed\n\n- Last.")
        earlier = fragment(NAME.replace("002Z", "001Z"), "### Fixed\n\n- First.")
        log = release(fragments=[same_time, fragment(), added, earlier], newline="\r\n")
        self.assertNotIn("\n", log.replace("\r\n", ""))
        notes = render_notes(content=log)["v0.4.1"]
        self.assertIn("### Added\n\n- Feature.\n\n### Fixed\n\n- First.\n" + ENTRY.split("\n\n")[1]
                      + "\n- Last.", notes)
        self.assertNotIn(INSTRUCTIONS, notes)
        self.assertIn('v0.4.1...develop> "Next"', log)
        self.assertIn("[Full Changelog][0.4.1]", notes)
        self.assertIn("compare/v0.4.0...v0.4.1", notes)
        self.assertEqual(render_notes(content=log)["v0.4.0"],
                         render_notes(content="## [Unreleased]\n\n" + HISTORY)["v0.4.0"])

    def test_direct_notes_share_categories_without_splitting_subsections(self):
        for subsection in ["", "\n  ### Detail\n  Continued.", "\n  #### Detail\n  Continued."]:
            existing = "- Existing item." + subsection
            log = release("### Fixed\n\n" + existing, [fragment()])
            body = render_notes(content=log)["v0.4.1"]
            self.assertEqual(body.count("### Fixed"), 1)
            self.assertIn(existing, body)
            self.assertEqual(body.index("Preserve") < body.index("Existing item"), bool(subsection))
            self.assertLess(log.index(INSTRUCTIONS), log.index("## [0.4.1]"))

    def test_list_item_headings_are_not_release_categories(self):
        existing = "### Added\n\n- First.\n  ### Fixed\n  Nested text.\n- Another addition."
        body = render_notes(content=release(existing, [fragment()]))["v0.4.1"]
        self.assertIn(existing + "\n\n" + ENTRY, body)

    def test_headings_cannot_split_multiline_comments(self):
        with self.assertRaisesRegex(SystemExit, "comment"):
            release("### Fixed <!--\nnote -->\n\n#### Details\n\n- Existing.", [fragment()])
        with self.assertRaisesRegex(ValueError, "comment"):
            render_notes(content="## [Unreleased] <!--\nnote -->\n\n" + HISTORY)
        log = release("### Fixed <!-- note -->\n\n#### Details\n\n- Existing.", [fragment()])
        self.assertIn("### Fixed <!-- note -->\n\n- Preserve", log)

    def test_rejects_ambiguous_history_and_misplaced_instructions(self):
        for history in [HISTORY.replace("v0.4.0...", "v0.3.1..."), HISTORY + HISTORY,
                        HISTORY + "[0.4.1]: https://example.com\n", HISTORY + "more text"]:
            with self.subTest(history=history), self.assertRaises(SystemExit):
                release("- Item.", history=history)
        with self.assertRaises(SystemExit):
            release("- Item.\n" + INSTRUCTIONS)
