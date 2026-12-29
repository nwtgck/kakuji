"""Render a tagged release or plan corrections from a saved release list.

GitHub API access, credentials and publication stay in the workflows.
"""
import argparse
import json
from pathlib import Path
import re
import sys

from changelog_format import MAX_BODY_BYTES, REFERENCE_PATTERN, VERSION_CORE, reference_key, render_notes


TAG_PATTERN = re.compile(rf'v{VERSION_CORE}')
ATTESTATION_LINE = re.compile(r'^(?:\[Full Changelog\]\[[0-9.]+\] · )?\[Build Attestation\]', re.MULTILINE)
ATTESTATION_REFERENCE = re.compile(r'\[(attestation(?:-[1-9][0-9]*)?)\]: (\S+)')


def split_reference_footer(*, body: str) -> tuple[str, list[str]]:
    text = body.replace('\r\n', '\n').rstrip('\n')
    prose, separator, footer = text.rpartition('\n\n')
    references = footer.split('\n')
    if separator and all(REFERENCE_PATTERN.fullmatch(line) for line in references):
        return prose, references
    return text, []


def with_attestation(*, body: str, tag: str, url: str) -> str:
    if ATTESTATION_LINE.search(body):
        raise ValueError(f'Ambiguous build attestation in the changelog for {tag}.')
    prose, references = split_reference_footer(body=body)
    labels = {reference_key(label=label) for label in re.findall(r'\[([^\[\]]+)\]', body)}
    label = 'attestation'
    suffix = 1
    while label in labels:
        label = f'attestation-{suffix}'
        suffix += 1
    link = f'[Build Attestation][{label}]'
    if prose.rsplit('\n', 1)[-1] == f'[Full Changelog][{tag[1:]}]':
        prose += f' · {link}'
    else:
        prose = '\n\n'.join(filter(None, (prose, link)))
    references.append(f'[{label}]: {url}')
    body = prose + '\n\n' + '\n'.join(references) + '\n'
    if len(body.encode('utf-8')) > MAX_BODY_BYTES:
        raise ValueError(f'Release {tag} exceeds the release-note size limit.')
    return body


def validate_releases(*, releases: object) -> list[dict]:
    if not isinstance(releases, list):
        raise ValueError('Expected a release snapshot array.')
    ids, tags = set(), set()
    for release in releases:
        if not isinstance(release, dict):
            raise ValueError('Invalid release snapshot entry.')
        release_id, tag = release.get('id'), release.get('tag_name')
        if type(release_id) is not int or not 0 < release_id <= 2**53 - 1:
            raise ValueError('Invalid release ID.')
        if not isinstance(tag, str) or not tag or release_id in ids or tag in tags:
            raise ValueError('Invalid or duplicate release identity.')
        if type(release.get('draft')) is not bool or type(release.get('prerelease')) is not bool:
            raise ValueError('Missing release publication state.')
        if 'body' not in release or (release['body'] is not None and not isinstance(release['body'], str)):
            raise ValueError('Invalid release body.')
        ids.add(release_id)
        tags.add(tag)
    return releases


def attestation_pattern(repository):
    return re.compile(rf'https://github\.com/{re.escape(repository)}/attestations/[1-9][0-9]*')


def previous_attestation(body, tag, repository):
    # Preserve links already issued, including Kakuji's original inline form.
    if len(ATTESTATION_LINE.findall(body)) > 1:
        raise ValueError(f'Ambiguous build attestation in {tag}. Review the release before syncing.')
    trusted = attestation_pattern(repository)
    inline = re.fullmatch(r'\[Build Attestation\]\((\S+)\)', body.partition('\n')[0].rstrip('\r'))
    if inline and trusted.fullmatch(inline[1]):
        return inline[1]
    prose, references = split_reference_footer(body=body)
    match = ATTESTATION_REFERENCE.fullmatch(references[-1]) if references else None
    if match and trusted.fullmatch(match[2]):
        link = f'[Build Attestation][{match[1]}]'
        if prose.rsplit('\n', 1)[-1] in (link, f'[Full Changelog][{tag[1:]}] · {link}'):
            return match[2]
    if '[Build Attestation]' in body:
        raise ValueError(f'Unrecognized build attestation in {tag}. Review the release before syncing.')
    return None


def publication(tag, url, repository, tagged, canonical=None):
    if not attestation_pattern(repository).fullmatch(url):
        raise ValueError('Expected a build attestation for this repository.')
    # A suffixed tag is a draft and may predate release preparation.
    if not TAG_PATTERN.fullmatch(tag):
        if not tag.startswith('v') or re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', tag):
            raise ValueError(f'Invalid release tag: {tag}')
        return with_attestation(body='', tag=tag, url=url)
    notes = render_notes(content=tagged)
    if tag not in notes:
        raise ValueError(f'{tag} is missing from the tagged CHANGELOG.md.')
    # A correction may have landed on develop while the tag was building.
    if canonical is not None:
        notes.update(render_notes(content=canonical))
    return with_attestation(body=notes[tag], tag=tag, url=url)


def plan_updates(changelog, releases, repository):
    notes = render_notes(content=changelog)
    updates = []
    for release in validate_releases(releases=releases):
        tag = release['tag_name']
        if release['draft'] or release['prerelease'] or tag not in notes:
            continue
        previous = release['body'] or ''
        body = notes[tag]
        url = previous_attestation(previous, tag, repository)
        if url:
            body = with_attestation(body=body, tag=tag, url=url)
        # GitHub can normalize line endings. Keep meaningful Markdown spaces.
        if previous.replace('\r\n', '\n').rstrip('\n') != body.rstrip('\n'):
            updates.append({'id': release['id'], 'tag_name': tag, 'body': body})
    return sorted(updates, key=lambda update: update['id'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--changelog', type=Path, required=True)
    commands = parser.add_subparsers(dest='operation', required=True)
    publish = commands.add_parser('publish')
    publish.add_argument('--tag', required=True)
    publish.add_argument('--attestation-url', required=True)
    publish.add_argument('--canonical', type=Path)
    sync = commands.add_parser('sync')
    sync.add_argument('--releases', type=Path, required=True)
    args = parser.parse_args()
    try:
        changelog = args.changelog.read_text(encoding='utf-8')
        if args.operation == 'publish':
            canonical = args.canonical.read_text(encoding='utf-8') if args.canonical else None
            sys.stdout.write(publication(args.tag, args.attestation_url, args.repository, changelog, canonical))
        else:
            releases = json.loads(args.releases.read_text(encoding='utf-8'))
            print(json.dumps(plan_updates(changelog, releases, args.repository), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f'Release-note planning failed: {error}\n')


if __name__ == '__main__':
    main()
