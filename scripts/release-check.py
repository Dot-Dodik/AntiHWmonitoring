#!/usr/bin/env python3
"""Validate release identity and reject tracked signing material."""
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ('.jks', '.keystore', '.pem', '.key', '.p12', '.pfx', '.pk8', '.mobileprovision')


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    require(len(sys.argv) == 2, 'usage: release-check.py VERSION')
    expected = sys.argv[1]
    cargo = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
    android = tomllib.loads((ROOT / 'android/Cargo.toml').read_text())['package']['version']
    gradle = (ROOT / 'android/build.gradle').read_text()
    require(cargo == expected and android == expected, 'Cargo version mismatch')
    for path, names in [('Cargo.lock', ['rustmon']), ('android/Cargo.lock', ['hwandroid', 'rustmon'])]:
        packages = tomllib.loads((ROOT / path).read_text())['package']
        for name in names:
            versions = [p['version'] for p in packages if p['name'] == name and 'source' not in p]
            require(versions == [expected], f'{path}: {name} version mismatch')
    require(f"versionName '{expected}'" in gradle, 'Android versionName mismatch')
    for name in ('compose.yaml', 'compose.ha.yaml'):
        tags = re.findall(r'rustmon:([0-9A-Za-z._-]+)', (ROOT / name).read_text())
        require(tags and all(tag == expected for tag in tags), f'{name} image mismatch: {tags}')
    require(expected in (ROOT / 'README.md').read_text(), 'README version mismatch')
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).split(b'\0')
    bad = [p.decode() for p in tracked if p and p.decode().lower().endswith(FORBIDDEN)]
    require(not bad, 'tracked signing material: ' + ', '.join(bad))
    for dockerfile in ('Dockerfile',):
        text = (ROOT / dockerfile).read_text()
        require(re.search(r'USER\s+10001\b', text), f'{dockerfile} must run as UID 10001')
    print(f'PASS release identity {expected}; no tracked signing material')


if __name__ == '__main__':
    main()
