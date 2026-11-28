#!/usr/bin/env python3
"""Refresh Vault release metadata and notices; never replace original artifacts."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import urllib.parse
import urllib.request

from verify_release import ROOT, RELEASE, verify

REPO = 'p3e/vault-firmware'
BASE = f'https://api.github.com/repos/{REPO}'
SOURCE_COMMIT = '319a7c03a6b046bfc7a002f81f6b3d9614af3912'


def request(url, method='GET', payload=None, binary=False):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'api.github.com', 'uploads.github.com'}:
        raise ValueError('Unexpected GitHub API host')
    data = payload if binary else json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
        'Accept': 'application/vnd.github+json',
        'Content-Type': 'application/octet-stream' if binary else 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'Vault-release',
    })
    with urllib.request.urlopen(req, timeout=60) as response:
        return json.load(response)


def attribution_bundle():
    """Package public notices only, with stable timestamps and explicit roots."""
    repo = ROOT.parent
    paths = [repo / 'CREDITS.md', repo / 'LICENSE', ROOT / 'LICENSE', ROOT / 'NOTICE.md']
    for directory in (repo / 'LICENSES', ROOT / 'licenses'):
        paths.extend(sorted(directory.iterdir()))
    raw = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for path in sorted(paths):
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f'Unexpected attribution file: {path.name}')
                data = path.read_bytes()
                info = tarfile.TarInfo('vault-attribution/' + str(path.relative_to(repo)))
                info.size, info.mode, info.mtime = len(data), 0o644, 0
                tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def validate_release(release, expected):
    if release['draft'] or not release['prerelease'] or release['target_commitish'] != SOURCE_COMMIT:
        raise ValueError('Existing prerelease does not match the original publication')
    assets = {asset['name']: asset for asset in release['assets']}
    for name, pin in expected.items():
        asset = assets.get(name)
        if (asset is None or asset.get('state') != 'uploaded' or
                asset.get('digest') != 'sha256:' + pin['sha256'] or asset.get('size') != pin['size']):
            raise ValueError(f'Original release asset changed or missing: {name}')


def publish():
    if os.environ.get('GITHUB_REPOSITORY') != REPO or os.environ.get('GITHUB_REF') != 'refs/heads/master':
        raise ValueError('Release metadata updates require the Vault master branch')
    commit = os.environ['GITHUB_SHA']
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Invalid documentation commit')
    verify(source_commit=SOURCE_COMMIT)
    inventory = json.loads((RELEASE / 'original-assets.json').read_text())
    data = attribution_bundle()
    digest = hashlib.sha256(data).hexdigest()
    name = f'vault-attribution-{digest[:16]}.tar.gz'
    # Validate both releases before any mutation. Original CAPs, source archive,
    # checksums and tags are never created, replaced, moved or deleted here.
    releases = []
    for kind, title, note in [('btc-eth', 'BTC / ETH', 'BTC-ETH.md'), ('xmr', 'XMR', 'XMR.md')]:
        tag = f'vault-{kind}-v0.1.0-pre.1'
        release = request(BASE + '/releases/tags/' + tag)
        validate_release(release, inventory[tag])
        ref = request(BASE + '/git/ref/tags/' + tag)
        if ref['object']['type'] != 'commit' or ref['object']['sha'] != SOURCE_COMMIT:
            raise ValueError('Original release tag has moved')
        releases.append((release, title, note, inventory[tag]))
    for release, title, note, expected in releases:
        remote = {asset['name']: asset for asset in release['assets']}
        if name in remote:
            if remote[name].get('digest') != 'sha256:' + digest or remote[name].get('state') != 'uploaded':
                raise ValueError('Existing attribution asset differs')
        else:
            url = release['upload_url'].split('{', 1)[0] + '?' + urllib.parse.urlencode({'name': name})
            uploaded = request(url, 'POST', data, binary=True)
            if uploaded.get('digest') != 'sha256:' + digest or uploaded.get('state') != 'uploaded':
                raise ValueError('Uploaded attribution supplement did not verify')
        body = (RELEASE / note).read_text()
        body += (f'\n\nOriginal firmware/source commit: `{SOURCE_COMMIT}`.\n\n'
                 f'Project: [Vault](https://github.com/{REPO}). '
                 f'[Full credits and code provenance](https://github.com/{REPO}/blob/{commit}/CREDITS.md).\n\n'
                 f'The original CAPs, source archive, checksums and tags are unchanged. '
                 f'Updated credits and license notices are also attached as `{name}` '
                 f'(SHA-256 `{digest}`). This supplement is separate from the original `SHA256SUMS`.\n')
        updated = request(BASE + f"/releases/{release['id']}", 'PATCH', {
            'name': f'Vault — {title} 0.1.0-pre.1', 'body': body,
        })
        validate_release(updated, expected)
        print(updated['html_url'])


if __name__ == '__main__':
    publish()
