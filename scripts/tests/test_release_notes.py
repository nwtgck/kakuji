"""Exercise publication and synchronization without API access or credentials."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from changelog_format import render_notes
from plan_release_notes import plan_updates, publication


REPOSITORY = "nwtgck/kakuji"
URL = "https://github.com/nwtgck/kakuji/attestations/123"
TAG = "v0.2.0"
CHANGELOG = """# Changelog

## [Unreleased]

- Not released yet.

## [0.2.0] - 2026-12-21

### Added

- Add [support][guide].

## [0.1.0] - 2026-12-19

### Fixed

- An earlier fix.

[Unreleased]: https://example.org/compare/v0.2.0...develop
[0.2.0]: https://example.org/compare/v0.1.0...v0.2.0
[guide]: https://example.org/guide
"""


def release(**changes):
    return {"id": 7, "tag_name": TAG, "body": "original", "draft": False, "prerelease": False} | changes


class ReleaseNotesTests(unittest.TestCase):
    def test_publication_uses_the_correct_section_and_footer(self):
        current = CHANGELOG.replace("Add [support]", "Corrected [support]")
        result = publication(TAG, URL, REPOSITORY, CHANGELOG, current)
        self.assertIn("Corrected [support]", result)
        self.assertIn("[Full Changelog][0.2.0] · [Build Attestation][attestation]", result)
        self.assertIn("[guide]: https://example.org/guide", result)
        self.assertTrue(result.endswith(f"[attestation]: {URL}\n"))
        for excluded in ("Not released", "Earlier", "earlier fix", "Unreleased", "## [0.2.0]"):
            self.assertNotIn(excluded, result)

    def test_version_must_exist_in_tag_even_if_already_on_develop(self):
        empty = "# Changelog\n\n## [Unreleased]\n"
        with self.assertRaisesRegex(ValueError, "missing"):
            publication(TAG, URL, REPOSITORY, empty, CHANGELOG)
        self.assertEqual(publication(TAG, URL, REPOSITORY, CHANGELOG, empty),
                         publication(TAG, URL, REPOSITORY, CHANGELOG))
        for bad in ("", URL.replace("kakuji", "other"), URL + "?ref=develop"):
            with self.assertRaises(ValueError):
                publication(TAG, bad, REPOSITORY, CHANGELOG)
        with self.assertRaises(ValueError):
            publication("v00.2.0", URL, REPOSITORY, CHANGELOG)

    def test_draft_needs_no_version_entry(self):
        draft = publication("v0.3.0-release-trigger-1", URL, REPOSITORY, CHANGELOG)
        self.assertEqual(draft, f"[Build Attestation][attestation]\n\n[attestation]: {URL}\n")

    def test_sync_filters_and_is_idempotent(self):
        releases = [release(id=1, tag_name="v0.1.0", body=None), release(body=f"[Build Attestation]({URL})\n\nOld notes"),
                    release(id=3, tag_name="v0.3.0")]
        edits = plan_updates(CHANGELOG, releases, REPOSITORY)
        self.assertEqual([edit["id"] for edit in edits], [1, 7])
        self.assertNotIn("Attestation", edits[0]["body"])
        self.assertNotIn("Full Changelog", edits[0]["body"])
        self.assertEqual(edits[1]["body"], publication(TAG, URL, REPOSITORY, CHANGELOG))
        for old, edit in zip(releases, edits):
            old.update(edit)
        self.assertEqual(plan_updates(CHANGELOG, releases, REPOSITORY), [])
        releases[1]["body"] = releases[1]["body"].rstrip("\n").replace("\n", "\r\n")
        self.assertEqual(plan_updates(CHANGELOG, releases, REPOSITORY), [])
        for extra in ({"draft": True}, {"prerelease": True}, {"tag_name": "v0.2.0-test"}):
            self.assertEqual(plan_updates(CHANGELOG, [release(**extra)], REPOSITORY), [])

    def test_corrections_keep_attestation_including_label_collisions(self):
        old = publication(TAG, URL, REPOSITORY, CHANGELOG).replace("\n", "\r\n")
        new = CHANGELOG.replace("[support][guide]", "[support][attestation]").replace("[guide]:", "[attestation]:")
        edits = plan_updates(new, [release(body=old)], REPOSITORY)
        self.assertEqual(edits[0]["body"], publication(TAG, URL, REPOSITORY, new))
        self.assertIn(f"[attestation-1]: {URL}", edits[0]["body"])
        self.assertEqual(plan_updates(new, [release(body=edits[0]["body"])], REPOSITORY), [])

    def test_sync_never_chooses_between_two_attestations(self):
        inline = f"[Build Attestation]({URL}4)\n\n"
        for body in (f"[Build Attestation]({URL})", publication(TAG, URL, REPOSITORY, CHANGELOG)):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, "Ambiguous"):
                plan_updates(CHANGELOG, [release(body=inline + body)], REPOSITORY)
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            publication(TAG, URL, REPOSITORY, CHANGELOG.replace("### Added", inline + "### Added"))
        example = CHANGELOG.replace("Add [support]", "Add `[Build Attestation](URL)` [support]")
        body = publication(TAG, URL, REPOSITORY, example)
        self.assertEqual(plan_updates(example, [release(body=body)], REPOSITORY), [])

    def test_reject_ambiguous_data_before_writing(self):
        for snapshot in ([release(), release(id=2)], [release(), release(tag_name="v0.1.0")],
                         [release(draft=None)], [release(id=True)], [release(body=42)],
                         [release(body="[Build Attestation](https://example.org)")]):
            with self.subTest(snapshot=snapshot), self.assertRaises(ValueError):
                plan_updates(CHANGELOG, snapshot, REPOSITORY)

    def test_rendering_handles_comments_code_and_omits_unrelated_definitions(self):
        example = "<!--\n## [Unreleased]\n-->\n\n```md\n## [0.9.0] - 2026-12-23\n```"
        content = CHANGELOG.replace("### Added", example + "\n\n### Added")
        notes = render_notes(content=content.replace("\n", "\r\n"))
        self.assertEqual(list(notes), [TAG, "v0.1.0"])
        self.assertIn(example, notes[TAG])
        self.assertNotIn("[guide]", notes["v0.1.0"])

    def test_reject_invalid_history_and_oversize_notes(self):
        for change in (CHANGELOG.replace("2026-12-21", "2026-02-30"),
                       CHANGELOG.replace("0.1.0", "0.2.0"),
                       CHANGELOG + "[guide]: https://duplicate.test\n",
                       CHANGELOG + "Text after footer.\n", CHANGELOG + "<!--",
                       CHANGELOG.replace("Add [support]", "あ" * 42000)):
            with self.assertRaises(ValueError):
                render_notes(content=change)

    def test_allow_for_the_attestation_before_creating_the_release_branch(self):
        header = "## [Unreleased]\n\n## [0.2.0] - 2026-12-21\n"
        with self.assertRaisesRegex(ValueError, "size limit"):
            render_notes(content=header + "X" * 124930)
        body = publication(TAG, URL, REPOSITORY, header + "X" * 124740)
        self.assertLessEqual(len(body.encode()), 125000)

    def test_repository_changelog(self):
        notes = render_notes(content=(ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        for tag in ("v0.1.0", "v0.2.0", "v0.3.0", "v0.3.1", "v0.4.0"):
            self.assertIn(tag, notes)
        previous = None
        for tag in reversed(notes):
            body = notes[tag]
            self.assertNotIn("[Unreleased]:", body)
            self.assertIn(f"[Full Changelog][{tag[1:]}]", body)
            destination = f"compare/{previous}...{tag}" if previous else f"commits/{tag}"
            self.assertIn(f"[{tag[1:]}]: https://github.com/{REPOSITORY}/{destination}\n", body)
            previous = tag
