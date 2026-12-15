"""Build portable and click-to-install agent artifacts from explicit inputs. Requires Python 3.11+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
OUT = ROOT / 'target' / 'packages'

DEFAULT_ENV = """# AntiHWmonitoring Linux Agent Configuration
# SERVER_ADDR=192.168.55.112:8082
# AGENT_TOKEN=<TEMPEL_AGENT_TOKEN_DARI_SERVER>
SITE=default
INTERVAL=15
"""


def write_sha256(path: Path) -> str:
    with path.open('rb') as fp:
        checksum = hashlib.file_digest(fp, 'sha256').hexdigest()
    (path.parent / (path.name + '.sha256')).write_text(
        f'{checksum}  {path.name}\n', encoding='ascii'
    )
    print('Verified', path.name, checksum)
    return checksum


def check_report(executable):
    env = {'SITE': 'lab', 'MONITOR_HOST': 'package-test', 'PATH': os.environ['PATH']}
    for k in ('SystemRoot', 'SystemDrive', 'TEMP', 'TMP', 'ProgramData'):
        if k in os.environ:
            env[k] = os.environ[k]
    report = json.loads(subprocess.check_output([executable, '--print-report'], env=env, timeout=20))
    if report['version'] != 2 or report['host'] != 'package-test' or not report['metrics']:
        raise ValueError('Invalid packaged agent report')


def verify_windows_static_crt(exe_path: Path):
    data = exe_path.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    dd_off = opt + (112 if magic == 0x20B else 96)
    imp_rva = struct.unpack_from('<I', data, dd_off + 8)[0]
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        s = sec_off + i * 40
        v_size, v_addr, raw_size, raw_ptr = struct.unpack_from('<IIII', data, s + 8)
        sections.append((v_addr, max(v_size, raw_size), raw_ptr))

    def rva_to_off(rva):
        for v_addr, size, raw_ptr in sections:
            if v_addr <= rva < v_addr + size:
                return raw_ptr + (rva - v_addr)
        return -1

    dlls = []
    off = rva_to_off(imp_rva)
    while off >= 0:
        name_rva = struct.unpack_from('<I', data, off + 12)[0]
        if name_rva == 0:
            break
        n_off = rva_to_off(name_rva)
        end = data.index(0, n_off)
        dlls.append(data[n_off:end].decode('ascii', errors='replace'))
        off += 20

    print('Windows PE imported DLLs:', ', '.join(dlls))
    bad = [d for d in dlls if 'vcruntime' in d.lower() or 'msvcp' in d.lower()]
    if bad:
        raise ValueError(f'Dynamic CRT DLLs detected in Windows binary: {bad}')


def build_rpm(folder: Path, unit_text: str):
    if not shutil.which('rpmbuild'):
        print('Skipping .rpm build: rpmbuild not found')
        return
    rpm_top = folder / 'rpmbuild'
    for sub in ('BUILD', 'RPMS', 'SOURCES', 'SPECS', 'SRPMS'):
        (rpm_top / sub).mkdir(parents=True, exist_ok=True)
    sources = rpm_top / 'SOURCES'
    shutil.copyfile(ROOT / 'target/release/agent', sources / 'hwmonitoring-agent')
    (sources / 'hwmonitoring-agent.service').write_text(unit_text)
    (sources / 'agent.env').write_text(DEFAULT_ENV)

    spec = rpm_top / 'SPECS/hwmonitoring-agent.spec'
    spec.write_text(f"""%global debug_package %{{nil}}
%define _build_id_links none

Name:           hwmonitoring-agent
Version:        {VERSION}
Release:        1
Summary:        Native Rust infrastructure monitoring agent for AntiHWmonitoring
License:        MIT
BuildArch:      x86_64
Requires:       coreutils, systemd

%description
Native Rust infrastructure monitoring agent for AntiHWmonitoring.

%install
mkdir -p %{{buildroot}}/usr/bin %{{buildroot}}/lib/systemd/system %{{buildroot}}/etc/hwmonitoring %{{buildroot}}/var/lib/hwmonitoring
install -m 0755 %{{_sourcedir}}/hwmonitoring-agent %{{buildroot}}/usr/bin/hwmonitoring-agent
install -m 0644 %{{_sourcedir}}/hwmonitoring-agent.service %{{buildroot}}/lib/systemd/system/hwmonitoring-agent.service
install -m 0600 %{{_sourcedir}}/agent.env %{{buildroot}}/etc/hwmonitoring/agent.env

%files
/usr/bin/hwmonitoring-agent
/lib/systemd/system/hwmonitoring-agent.service
%config(noreplace) %attr(0600, root, root) /etc/hwmonitoring/agent.env
%dir %attr(0700, root, root) /var/lib/hwmonitoring

%post
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable hwmonitoring-agent.service >/dev/null 2>&1 || true
if grep -Eq '^AGENT_TOKEN=.{{24,}}' /etc/hwmonitoring/agent.env 2>/dev/null; then
  systemctl restart hwmonitoring-agent.service >/dev/null 2>&1 || true
fi

%preun
if [ "$1" -eq 0 ]; then
  systemctl disable --now hwmonitoring-agent.service >/dev/null 2>&1 || true
fi
""")
    subprocess.run(
        ['rpmbuild', '-bb', '--target', 'x86_64', '--define', f'_topdir {rpm_top}', str(spec)],
        check=True,
    )
    rpm_built, = (rpm_top / 'RPMS').rglob('hwmonitoring-agent-*.rpm')
    rpm_dest = OUT / f'hwmonitoring-agent-{VERSION}-linux-x86_64.rpm'
    shutil.copyfile(rpm_built, rpm_dest)
    write_sha256(rpm_dest)


def linux(folder, dest):
    tree = folder / 'package'
    binary = tree / 'usr/bin/hwmonitoring-agent'
    unit = tree / 'lib/systemd/system/hwmonitoring-agent.service'
    env_file = tree / 'etc/hwmonitoring/agent.env'
    docs = tree / 'usr/share/doc/hwmonitoring-agent'
    for d in (binary.parent, unit.parent, env_file.parent, docs, tree / 'DEBIAN'):
        d.mkdir(parents=True)
    shutil.copyfile(ROOT / 'target/release/agent', binary)
    binary.chmod(0o755)
    unit_text = (ROOT / 'hwmonitoring-agent.service').read_text().replace('/usr/local/bin/', '/usr/bin/')
    unit.write_text(unit_text)
    env_file.write_text(DEFAULT_ENV)
    env_file.chmod(0o600)
    shutil.copyfile(ROOT / 'LICENSE', docs / 'copyright')
    shutil.copyfile(ROOT / 'README.md', docs / 'README.md')
    (tree / 'DEBIAN/control').write_text(f"""Package: hwmonitoring-agent
Version: {VERSION}
Architecture: amd64
Maintainer: AntiHWmonitoring maintainers <maintainers@example.invalid>
Depends: libc6 (>= 2.35), libgcc-s1, coreutils
Description: Native Rust monitoring agent for AntiHWmonitoring
""")
    (tree / 'DEBIAN/conffiles').write_text('/etc/hwmonitoring/agent.env\n')
    postinst = tree / 'DEBIAN/postinst'
    postinst.write_text("""#!/bin/sh
set -e
mkdir -p /var/lib/hwmonitoring /etc/hwmonitoring
chmod 0700 /var/lib/hwmonitoring
if [ -f /etc/hwmonitoring/agent.env ]; then
  chmod 0600 /etc/hwmonitoring/agent.env
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable hwmonitoring-agent.service >/dev/null 2>&1 || true
  if grep -Eq '^AGENT_TOKEN=.{24,}' /etc/hwmonitoring/agent.env 2>/dev/null; then
    systemctl restart hwmonitoring-agent.service >/dev/null 2>&1 || true
  fi
fi
exit 0
""")
    postinst.chmod(0o755)
    prerm = tree / 'DEBIAN/prerm'
    prerm.write_text("""#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now hwmonitoring-agent.service >/dev/null 2>&1 || true
fi
exit 0
""")
    prerm.chmod(0o755)
    subprocess.run(['dpkg-deb', '--root-owner-group', '--build', tree, dest], check=True)
    test = folder / 'extracted'
    subprocess.run(['dpkg-deb', '--extract', dest, test], check=True)
    check_report(test / binary.relative_to(tree))
    if (test / unit.relative_to(tree)).read_bytes() != unit.read_bytes():
        raise ValueError('Unit mismatch')
    build_rpm(folder, unit_text)


def find_wix_tool(name: str):
    exe = shutil.which(name)
    if exe:
        return exe
    for cand in sorted(Path('C:/Program Files (x86)').glob(f'WiX Toolset*/bin/{name}')):
        if cand.is_file():
            return str(cand)
    return None


def windows(folder, dest):
    exe_path = ROOT / 'target/release/agent.exe'
    verify_windows_static_crt(exe_path)
    inputs = {
        'hwmonitoring-agent.exe': exe_path,
        'README.md': ROOT / 'README.md',
        'LICENSE': ROOT / 'LICENSE',
    }
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as package:
        for name, path in inputs.items():
            package.write(path, name)
    with zipfile.ZipFile(dest) as package:
        if set(package.namelist()) != set(inputs) or package.testzip():
            raise ValueError('Invalid Windows archive')
        package.extractall(folder)
    check_report(folder / 'hwmonitoring-agent.exe')

    candle = find_wix_tool('candle.exe')
    light = find_wix_tool('light.exe')
    wxs = ROOT / 'installers/wix/hwmonitoring-agent.wxs'
    if candle and light and wxs.is_file():
        wixobj = folder / 'hwmonitoring-agent.wixobj'
        msi_out = OUT / f'hwmonitoring-agent-{VERSION}-windows-x64.msi'
        subprocess.run(
            [candle, '-nologo', '-arch', 'x64', str(wxs), '-out', str(wixobj)],
            cwd=ROOT,
            check=True,
        )
        subprocess.run(
            [
                light,
                '-nologo',
                '-spdb',
                '-ext',
                'WixUIExtension',
                '-cultures:en-us',
                '-sice:ICE61',
                str(wixobj),
                '-out',
                str(msi_out),
            ],
            cwd=ROOT,
            check=True,
        )
        write_sha256(msi_out)


def android(folder, dest):
    apk, = (ROOT / 'android/build/outputs/apk/release').glob('*-unsigned.apk')
    with zipfile.ZipFile(apk) as z:
        required = {'AndroidManifest.xml', 'classes.dex', 'lib/arm64-v8a/libhwandroid.so'}
        if not required.issubset(z.namelist()) or z.testzip():
            raise ValueError('Missing native Android components')
        if any(
            n.lower().endswith(('.jks', '.keystore', '.pem', '.key', '.p12', '.rsa', '.dsa', '.ec'))
            for n in z.namelist()
        ):
            raise ValueError('Unexpected signing material')
    shutil.copyfile(apk, dest)


if __name__ == '__main__':
    platforms = {
        'linux': (linux, 'linux-amd64.deb'),
        'windows': (windows, 'windows-x64.zip'),
        'android': (android, 'android-arm64-unsigned.apk'),
    }
    parser = argparse.ArgumentParser()
    parser.add_argument('platform', choices=platforms)
    build, suffix = platforms[parser.parse_args().platform]
    OUT.mkdir(parents=True, exist_ok=True)
    name = f'hwmonitoring-agent-{VERSION}-{suffix}'
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        file = folder / name
        build(folder, file)
        final_dest = OUT / name
        file.replace(final_dest)
        write_sha256(final_dest)
