#!/usr/bin/env python3
"""Verify published source/CAP hashes; optionally compare rebuilt CAP components."""
import argparse
import hashlib
import json
from pathlib import Path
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


def verify(rebuilt=False):
    manifest = json.loads((RELEASE / 'manifest.json').read_text())
    for name, expected in manifest['source_files'].items():
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise ValueError(f'Source hash mismatch: {name}')
    expected_java = {n for n in manifest['source_files'] if n.endswith('.java')}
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
    args = parser.parse_args()
    result = verify(args.rebuilt)
    print(f"Verified {len(result['source_files'])} source/build files and {len(result['builds'])} CAPs.")
