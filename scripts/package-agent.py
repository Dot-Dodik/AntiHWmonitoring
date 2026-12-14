"""Build portable agent artifacts from explicit inputs. Requires Python 3.11+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
OUT = ROOT / 'target' / 'packages'


def check_report(executable):
    env = {'SITE': 'lab', 'MONITOR_HOST': 'package-test', 'PATH': os.environ['PATH']}
    for k in ('SystemRoot', 'SystemDrive', 'TEMP', 'TMP'):
        if k in os.environ:
            env[k] = os.environ[k]
    report = json.loads(subprocess.check_output([executable, '--print-report'], env=env, timeout=20))
    if report['version'] != 2 or report['host'] != 'package-test' or not report['metrics']:
        raise ValueError('Invalid packaged agent report')


def linux(folder, dest):
    tree = folder / 'package'
    binary = tree / 'usr/bin/hwmonitoring-agent'
    unit = tree / 'lib/systemd/system/hwmonitoring-agent.service'
    docs = tree / 'usr/share/doc/hwmonitoring-agent'
    for d in (binary.parent, unit.parent, docs, tree / 'DEBIAN'):
        d.mkdir(parents=True)
    shutil.copyfile(ROOT / 'target/release/agent', binary)
    binary.chmod(0o755)
    unit.write_text((ROOT / 'hwmonitoring-agent.service').read_text().replace('/usr/local/bin/', '/usr/bin/'))
    shutil.copyfile(ROOT / 'LICENSE', docs / 'copyright')
    shutil.copyfile(ROOT / 'README.md', docs / 'README.md')
    (tree / 'DEBIAN/control').write_text(f"""Package: hwmonitoring-agent
Version: {VERSION}
Architecture: amd64
Maintainer: HWMonitoring contributors <maintainers@example.invalid>
Depends: libc6 (>= 2.39), libgcc-s1, coreutils
Description: Linux monitoring agent for HWMonitoring
""")
    subprocess.run(['dpkg-deb', '--root-owner-group', '--build', tree, dest], check=True)
    test = folder / 'extracted'
    subprocess.run(['dpkg-deb', '--extract', dest, test], check=True)
    check_report(test / binary.relative_to(tree))
    if (test / unit.relative_to(tree)).read_bytes() != unit.read_bytes():
        raise ValueError('Unit mismatch')


def windows(folder, dest):
    inputs = {'hwmonitoring-agent.exe': ROOT / 'target/release/agent.exe',
              'README.md': ROOT / 'README.md', 'LICENSE': ROOT / 'LICENSE'}
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as package:
        for name, path in inputs.items():
            package.write(path, name)
    with zipfile.ZipFile(dest) as package:
        if set(package.namelist()) != set(inputs) or package.testzip():
            raise ValueError('Invalid Windows archive')
        package.extractall(folder)
    check_report(folder / 'hwmonitoring-agent.exe')


def android(folder, dest):
    apk, = (ROOT / 'android/build/outputs/apk/release').glob('*-unsigned.apk')
    with zipfile.ZipFile(apk) as z:
        required = {'AndroidManifest.xml', 'classes.dex', 'lib/arm64-v8a/libhwandroid.so'}
        if not required.issubset(z.namelist()) or z.testzip():
            raise ValueError('Missing native Android components')
        if any(n.lower().endswith(('.jks', '.keystore', '.pem', '.key', '.p12', '.rsa', '.dsa', '.ec'))
               for n in z.namelist()):
            raise ValueError('Unexpected signing material')
    shutil.copyfile(apk, dest)


if __name__ == '__main__':
    platforms = {'linux': (linux, 'linux-amd64.deb'), 'windows': (windows, 'windows-x64.zip'),
                 'android': (android, 'android-arm64-unsigned.apk')}
    parser = argparse.ArgumentParser()
    parser.add_argument('platform', choices=platforms)
    build, suffix = platforms[parser.parse_args().platform]
    OUT.mkdir(parents=True, exist_ok=True)
    name = f'hwmonitoring-agent-{VERSION}-{suffix}'
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        file = folder / name
        build(folder, file)
        digest = hashlib.file_digest
        with file.open('rb') as fp:
            checksum = digest(fp, 'sha256').hexdigest()
        file.replace(OUT / name)
        (OUT / (name + '.sha256')).write_text(f'{checksum}  {name}\n', encoding='ascii')
        print('Verified', name, checksum)
