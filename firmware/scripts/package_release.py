#!/usr/bin/env python3
"""Create deterministic release assets from the explicit public source manifest."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import shutil
import tarfile

from verify_release import ROOT, RELEASE, verify


def package(output):
    manifest = verify()
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    archive = output / 'vault-firmware-0.1.0-pre.1-source.tar.gz'
    names = sorted(set(manifest['source_files']) | {
        'releases/0.1.0-pre.1/manifest.json',
        'releases/0.1.0-pre.1/VALIDATION.json',
        'releases/0.1.0-pre.1/BTC-ETH.md',
        'releases/0.1.0-pre.1/XMR.md',
    } | {f"releases/0.1.0-pre.1/{b['asset']}" for b in manifest['builds'].values()})
    with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for name in names:
                path = ROOT / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f'Invalid archive member: {name}')
                data = path.read_bytes()
                info = tarfile.TarInfo('vault-firmware-0.1.0-pre.1/firmware/' + name)
                info.size = len(data)
                info.mode = 0o755 if name == 'gradlew' else 0o644
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    assets = [archive]
    for name in ['manifest.json', 'VALIDATION.json'] + [b['asset'] for b in manifest['builds'].values()]:
        path = output / name
        shutil.copyfile(RELEASE / name, path)
        assets.append(path)
    checksums = output / 'SHA256SUMS'
    checksums.write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
                                 for p in sorted(assets)))
    assets.append(checksums)
    return assets


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    for path in package(args.output):
        print(path.name)
