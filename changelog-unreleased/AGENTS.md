# Unreleased changelog entries

Record notable changes here in English. Describe what changes for users or
contributors relative to the last release. Keep the entry with the implementation
and update it as the feature evolves. Delete it if the change is reverted before
release. If you fix a defect in an unreleased feature, update its description.

## Filename

Use `changes-YYYYMMDDTHHMMSS.sssZ-<topic>-<changelog-category>.md`.

- Use the current UTC timestamp when you create the file, with exactly three
  millisecond digits. Keep the original filename when revising an entry.
- Use a short lowercase topic with English letters, digits and single separating
  hyphens. If a name collides, get a new timestamp. Never overwrite another
  entry or append a random identifier.
- End the name with the lowercase category from the heading.

Keep related bullets in one file per topic and category. For example, new
image import options and a fix to existing import behavior share a topic
but use different category suffixes.

- `changes-20261112T063045.123Z-image-import-added.md` contains `### Added`.
- `changes-20261112T064500.456Z-image-import-fixed.md` contains `### Fixed`.

## Markdown format

Use UTF-8 without a byte-order mark and LF or CRLF line endings. Each file has
one category heading, a blank line, and one or more nonempty `- ` list items.

```markdown
### Added

- Read gzip-compressed images directly.
- Read Zstandard-compressed images directly.
```

Choose one of the six Keep a Changelog categories.

- `Added` for new features.
- `Changed` for intentional changes to existing behavior.
- `Deprecated` for features scheduled for removal.
- `Removed` for removed features.
- `Fixed` for corrections to unintended behavior.
- `Security` for changes addressing vulnerabilities.

Mark breaking changes with `**Breaking:**` at the start of the item, in the
appropriate category (usually `Changed` or `Removed`).

Keep each item to one paragraph. Long prose may wrap onto continuation lines
indented with exactly two spaces. Inline code, emphasis and inline links are
allowed. Use absolute links so they also work in published notes.
Write consecutive bullets without blank lines between them. Do not use nested
lists, extra paragraphs, headings, code blocks, HTML comments, reference
definitions, frontmatter, release version headings or release dates.

## Integration

Only direct children named `changes-*.md` are collected for a release. Entries
are grouped by category and ordered by the filename's UTC creation timestamp
within each category. The topic breaks ties. Bullets within a file keep their
written order. Existing direct notes in `CHANGELOG.md` are kept before the
corresponding entries, except that a category with lower-level subsections
receives entries before its entire existing body to avoid splitting a list
item or changing a subsection's scope.

Release preparation deletes the collected entry files. It keeps this
`AGENTS.md` and other nonmatching files. To check entries locally, run
`python3 -B -m unittest discover -s scripts/tests` from the repository root.
