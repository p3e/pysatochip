#!/usr/bin/env python3
"""Verify published source/CAP hashes; optionally compare rebuilt CAP components."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / 'releases/0.1.0-pre.1'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def components(path):
    with zipfile.ZipFile(path) as cap:
        names = cap.namelist()
        if len(names) != len(set(names)):
            raise ValueError('Duplicate ZIP entries')
        return {name: hashlib.sha256(cap.read(name)).hexdigest()
                for name in sorted(names) if name.endswith('.cap')}


def verify(rebuilt=False, source_commit=None):
    manifest = json.loads((RELEASE / 'manifest.json').read_text())
    if source_commit is not None and not re.fullmatch('[0-9a-f]{40}', source_commit):
        raise ValueError('Use the full 40-character source commit SHA')
    for name, expected in manifest['source_files'].items():
        path = ROOT / name
        if source_commit is not None:
            data = subprocess.check_output([
                'git', '-C', str(ROOT.parent), 'show',
                f'{source_commit}:firmware/{name}',
            ])
            actual = hashlib.sha256(data).hexdigest()
        else:
            actual = digest(path) if path.is_file() and not path.is_symlink() else None
        if actual != expected:
            raise ValueError(f'Source hash mismatch: {name}')
    expected_java = {n for n in manifest['source_files'] if n.endswith('.java')}
    if source_commit is not None:
        names = subprocess.check_output([
            'git', '-C', str(ROOT.parent), 'ls-tree', '-r', '--name-only',
            source_commit, '--', 'firmware/',
        ], text=True).splitlines()
        actual_java = {n.removeprefix('firmware/') for n in names
                       if n.endswith('.java') and any(
                           n.startswith(f'firmware/{m}/src/') for m in manifest['builds'])}
    else:
        actual_java = {str(p.relative_to(ROOT)) for module in manifest['builds']
                       for p in (ROOT / module / 'src').rglob('*.java')}
    if expected_java != actual_java:
        raise ValueError('Unlisted or missing Java sources')
    for module, build in manifest['builds'].items():
        cap = RELEASE / build['asset']
        if digest(cap) != build['sha256'] or components(cap) != build['components']:
            raise ValueError(f'CAP hash mismatch: {module}')
        if rebuilt:
            cap = ROOT / module / 'build/javacard' / f'vault-{module}.cap'
            if components(cap) != build['components']:
                raise ValueError(f'Rebuilt binary components differ: {module}')
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuilt', action='store_true')
    parser.add_argument('--source-commit', help='Verify historical source at this full commit SHA; CAPs still come from this checkout')
    args = parser.parse_args()
    result = verify(args.rebuilt, args.source_commit)
    print(f"Verified {len(result['source_files'])} source/build files and {len(result['builds'])} CAPs.")
    if args.source_commit:
        print(f'Source snapshot: {args.source_commit}')
