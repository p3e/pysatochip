#!/usr/bin/env python3
"""Publish two prereleases from reviewed assets. Never replace a published asset."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from package_release import package
from verify_release import RELEASE

REPO = 'p3e/pysatochip'
BASE = f'https://api.github.com/repos/{REPO}'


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
        'User-Agent': 'Vault-Firmware-release',
    })
    with urllib.request.urlopen(req, timeout=60) as response:
        return json.load(response)


def publish():
    if os.environ.get('GITHUB_REPOSITORY') != REPO or os.environ.get('GITHUB_REF') != 'refs/heads/master':
        raise ValueError('Release publishing is restricted to the upstream master branch')
    commit = os.environ['GITHUB_SHA']
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Invalid source commit')
    with tempfile.TemporaryDirectory(prefix='vault-release-') as temp:
        assets = package(Path(temp))
        # Both releases include all corresponding source, licenses, validation,
        # and the same complete checksum inventory. Only relevant CAPs attach.
        for kind, title, note in [('btc-eth', 'BTC / ETH', 'BTC-ETH.md'), ('xmr', 'XMR', 'XMR.md')]:
            tag = f'vault-{kind}-v0.1.0-pre.1'
            selected = [p for p in assets if not p.name.endswith('.cap') or
                        (kind == 'btc-eth' and 'btc-eth' in p.name) or
                        (kind == 'xmr' and 'xmr' in p.name)]
            existing = None
            # Listing includes drafts for the authenticated repository token.
            for rel in request(BASE + '/releases?per_page=100'):
                if rel['tag_name'] == tag:
                    existing = rel
                    break
            body = (RELEASE / note).read_text() + f'\n\nSource commit: `{commit}`.\n'
            if existing is None:
                existing = request(BASE + '/releases', 'POST', {
                    'tag_name': tag, 'target_commitish': commit,
                    'name': f'Vault Firmware — {title} 0.1.0-pre.1',
                    'body': body, 'draft': True, 'prerelease': True, 'make_latest': 'false',
                })
            elif existing['target_commitish'] != commit:
                raise ValueError(f'Release {tag} already targets a different commit')
            remote = {a['name']: a for a in existing['assets']}
            for path in selected:
                expected = 'sha256:' + hashlib.sha256(path.read_bytes()).hexdigest()
                if path.name in remote:
                    if remote[path.name].get('digest') != expected:
                        raise ValueError(f'Refusing to replace a different asset: {path.name}')
                    continue
                if not existing['draft']:
                    raise ValueError('Published release is incomplete; refusing to mutate it')
                url = existing['upload_url'].split('{', 1)[0] + '?' + urllib.parse.urlencode({'name': path.name})
                uploaded = request(url, 'POST', path.read_bytes(), binary=True)
                if uploaded.get('digest') != expected or uploaded.get('state') != 'uploaded':
                    raise ValueError('Uploaded asset did not verify')
            if existing['draft']:
                existing = request(BASE + f"/releases/{existing['id']}", 'PATCH', {
                    'body': body, 'draft': False, 'prerelease': True, 'make_latest': 'false',
                })
            if not existing['prerelease']:
                raise ValueError('Release must remain a prerelease')
            print(existing['html_url'])


if __name__ == '__main__':
    publish()
