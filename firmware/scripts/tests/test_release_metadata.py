import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import publish_release as publisher


class ReleaseMetadataTests(unittest.TestCase):
    def setUp(self):
        self.inventory = json.loads((publisher.RELEASE / 'original-assets.json').read_text())
        self.releases = {}
        for i, (tag, assets) in enumerate(self.inventory.items(), 1):
            self.releases[tag] = {
                'id': i, 'tag_name': tag, 'target_commitish': publisher.SOURCE_COMMIT,
                'draft': False, 'prerelease': True,
                'upload_url': f'https://uploads.github.com/repos/{publisher.REPO}/releases/{i}/assets{{?name,label}}',
                'html_url': f'https://github.com/{publisher.REPO}/releases/tag/{tag}',
                'assets': [{'name': name, 'size': pin['size'], 'digest': 'sha256:' + pin['sha256'],
                            'state': 'uploaded'} for name, pin in assets.items()],
            }
        self.calls = []
        self.tag_sha = publisher.SOURCE_COMMIT
        self.bad_upload = False

    def request(self, url, method='GET', payload=None, binary=False):
        self.calls.append((url, method, payload))
        if '/git/ref/tags/' in url:
            return {'object': {'type': 'commit', 'sha': self.tag_sha}}
        if '/releases/tags/' in url:
            return copy.deepcopy(self.releases[url.rsplit('/', 1)[1]])
        if method == 'POST':
            self.assertTrue(binary)
            self.assertIn('uploads.github.com', url)
            name = url.split('name=', 1)[1]
            item = {'name': name, 'size': len(payload), 'state': 'uploaded',
                    'digest': 'sha256:' + ('0' * 64 if self.bad_upload else hashlib.sha256(payload).hexdigest())}
            release_id = int(url.split('/releases/', 1)[1].split('/', 1)[0])
            next(r for r in self.releases.values() if r['id'] == release_id)['assets'].append(item)
            return item
        if method == 'PATCH':
            self.assertEqual({'name', 'body'}, set(payload))
            release_id = int(url.rsplit('/', 1)[1])
            return copy.deepcopy(next(r for r in self.releases.values() if r['id'] == release_id))
        self.fail(f'Unexpected network operation: {method} {url}')

    def run_publish(self, **environment):
        env = {'GITHUB_REPOSITORY': publisher.REPO, 'GITHUB_REF': 'refs/heads/master',
               'GITHUB_SHA': 'a' * 40, **environment}
        with patch.dict(os.environ, env), patch.object(publisher, 'request', self.request), patch('sys.stdout', new=io.StringIO()):
            publisher.publish()

    def test_refresh_only_adds_notices_and_edits_text_and_can_repeat(self):
        self.run_publish()
        self.run_publish()
        self.assertEqual(2, sum(method == 'POST' for _, method, _ in self.calls))
        self.assertEqual(4, sum(method == 'PATCH' for _, method, _ in self.calls))
        for release in self.releases.values():
            publisher.validate_release(release, self.inventory[release['tag_name']])

    def test_corrupt_second_release_stops_before_any_mutation(self):
        self.releases['vault-xmr-v0.1.0-pre.1']['assets'][0]['digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'asset changed'):
            self.run_publish()
        self.assertTrue(all(method == 'GET' for _, method, _ in self.calls))

    def test_moved_tag_stops_before_any_mutation(self):
        self.tag_sha = 'b' * 40
        with self.assertRaisesRegex(ValueError, 'tag has moved'):
            self.run_publish()
        self.assertTrue(all(method == 'GET' for _, method, _ in self.calls))

    def test_bad_upload_digest_prevents_metadata_update(self):
        self.bad_upload = True
        with self.assertRaisesRegex(ValueError, 'did not verify'):
            self.run_publish()
        self.assertFalse(any(method == 'PATCH' for _, method, _ in self.calls))

    def test_other_repository_or_branch_cannot_write(self):
        for env in ({'GITHUB_REPOSITORY': 'example/fork'}, {'GITHUB_REF': 'refs/heads/feature'}):
            with self.subTest(env=env), self.assertRaisesRegex(ValueError, 'Vault master branch'):
                self.run_publish(**env)
        self.assertEqual([], self.calls)

    def test_bundle_is_reproducible_and_contains_only_notices(self):
        data = publisher.attribution_bundle()
        self.assertEqual(data, publisher.attribution_bundle())
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            names = archive.getnames()
            self.assertIn('vault-attribution/CREDITS.md', names)
            self.assertIn('vault-attribution/firmware/licenses/LICENSE-Keycard', names)
            self.assertIn('vault-attribution/firmware/licenses/LICENSE-JCMathLib', names)
            self.assertTrue(all(m.isfile() and m.mtime == 0 for m in archive.getmembers()))
            self.assertTrue(all('/LICENSE' in name or '/licenses/' in name or name.endswith(('/CREDITS.md', '/NOTICE.md')) for name in names))


if __name__ == '__main__':
    unittest.main()
