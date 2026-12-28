#!/usr/bin/env python3
"""Build a first-install 128 GiB macOS Data seed for sheng on Linux.

This ports UniXNU's make-macos-data-seed.py from hdiutil/ditto to Linux APFS:
mkapfs creates the volume, the linux-apfs-rw kernel module mounts it through a
loop device, and packed_ramdisk.pack writes the DarwinBoot DBRDISK1 format.
The template-link policy (KEEP, READONLY, .AppleSetupDone, unixnu account and
automatic login) follows the pinned UniXNU script.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

TEMPLATE = 'System/Library/Templates/Data'
KEEP = ('private/', 'Users/', 'Library/Preferences/', 'Library/Keychains/')
DSLOCAL = 'private/var/db/dslocal/nodes/Default'
SETUP_SKIP = 'Library/Managed Preferences/com.apple.SetupAssistant.managed.plist'
LOGINWINDOW_PREFS = 'Library/Preferences/com.apple.loginwindow.plist'
KCPASSWORD = 'private/etc/kcpassword'
KEYBOARD_TYPE = 'Library/Preferences/com.apple.keyboardtype.plist'
USER_TEMPLATE = 'Library/User Template'
KCPASSWORD_KEY = bytes.fromhex('7d895223d2bcddeaa3b91f')
SETUP_SKIP_ITEMS = ['Accessibility', 'AdditionalPrivacySettings', 'Appearance', 'AppleID', 'AppStore', 'Biometric', 'Diagnostics',
                    'DisplayTone', 'EnableLockdownMode', 'FileVault', 'iCloudDiagnostics', 'iCloudStorage', 'Intelligence', 'Location',
                    'OSShowcase', 'Privacy', 'Restore', 'Safety', 'ScreenTime', 'Siri', 'SoftwareUpdate', 'TermsOfAddress', 'TextSize',
                    'TOS', 'TouchIDPrompt', 'UnlockWithWatch', 'Wallpaper', 'Welcome']
READONLY = ('Library/Apple', 'Library/Application Support/Apple', 'Library/Documentation', 'Library/WebServer')
SHENG_DATA_UUID = '79157BD4-6A8C-45D6-A0EB-11FEA89BDE46'


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def check_nxsb(path):
    try:
        with open(path, 'rb') as handle:
            handle.seek(32)
            return handle.read(4) == b'NXSB'
    except (OSError, ValueError):
        return False


def loop_show(image, *extra):
    result = subprocess.check_output(['losetup', '--find', '--show', *extra, str(image)], text=True)
    return result.strip().splitlines()[-1]


@contextlib.contextmanager
def ro_apfs(image, mountpoint):
    """Attach an IPSW OS disk image (raw APFS or partition table) read-only and mount it."""
    image = Path(image)
    mountpoint.mkdir(parents=True, exist_ok=True)
    loop = loop_show(image, '--read-only')
    try:
        dev = loop
        if not check_nxsb(loop):
            run(['losetup', '-d', loop])
            loop = loop_show(image, '--read-only', '--partscan')
            dev = None
            for attempt in range(50):
                candidates = sorted(loop.parent.glob(loop.name + 'p*'))
                dev = next((p for p in candidates if check_nxsb(p)), None)
                if dev:
                    break
                if attempt in (5, 20):
                    subprocess.run(['partx', '-u', loop], check=False)
                time.sleep(0.2)
            if not dev:
                raise SystemExit(f'no APFS container found in {image} ({loop})')
        run(['mount', '-t', 'apfs', '-o', 'ro', str(dev), str(mountpoint)])
        try:
            yield mountpoint
        finally:
            subprocess.run(['umount', str(mountpoint)], check=True)
    finally:
        subprocess.run(['losetup', '-d', loop], check=False)


@contextlib.contextmanager
def new_apfs(image, size_mib, volume_uuid, mountpoint):
    image = Path(image)
    image.parent.mkdir(parents=True, exist_ok=True)
    with image.open('wb') as handle:
        handle.truncate(int(size_mib) * 1024 * 1024)
    run(['mkapfs', '-L', 'Data', '-u', str(volume_uuid), str(image)])
    loop = loop_show(image)
    try:
        mountpoint.mkdir(parents=True, exist_ok=True)
        run(['mount', '-t', 'apfs', '-o', 'readwrite', loop, str(mountpoint)])
        try:
            yield mountpoint
        finally:
            subprocess.run(['umount', str(mountpoint)], check=True)
    finally:
        subprocess.run(['losetup', '-d', loop], check=False)


def copy_tree(source, destination):
    """Copy the template, owners, modes, hardlinks and symlinks with tar (no macOS-only xattr code)."""
    destination.mkdir(parents=True, exist_ok=True)
    sender = subprocess.Popen(['tar', '--numeric-owner', '-C', str(source), '-cpf', '-', '.'],
                              stdout=subprocess.PIPE)
    receiver = subprocess.Popen(['tar', '--numeric-owner', '-C', str(destination), '-xpf', '-'],
                                stdin=sender.stdout)
    sender.stdout.close()
    rc_receiver = receiver.wait()
    rc_sender = sender.wait()
    if rc_sender or rc_receiver:
        raise SystemExit(f'tar copy failed: sender={rc_sender} receiver={rc_receiver}')


def write_root(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chown(path, 0, 0)
    path.chmod(mode)


def add_user(dslocal, name, password, uid=501, real_name=None):
    salt, iterations = os.urandom(32), 50000
    entropy = hashlib.pbkdf2_hmac('sha512', password.encode(), salt, iterations, 128)
    shadow = plistlib.dumps({'SALTED-SHA512-PBKDF2': {'entropy': entropy, 'iterations': iterations, 'salt': salt}},
                            fmt=plistlib.FMT_BINARY)
    guid = str(uuid.uuid4()).upper()
    write_root(dslocal / 'users' / (name + '.plist'), plistlib.dumps({
        'name': [name], 'realname': [real_name or name], 'uid': [str(uid)], 'gid': ['20'],
        'home': ['/Users/' + name], 'shell': ['/bin/zsh'], 'generateduid': [guid], 'passwd': ['********'],
        'authentication_authority': [';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>', ';DisabledTags;SecureToken'],
        'ShadowHashData': [shadow], '_writers_passwd': [name], '_writers_realname': [name], '_writers_hint': [name],
    }, fmt=plistlib.FMT_BINARY), 0o600)
    for group in ('admin', 'staff'):
        path = dslocal / 'groups' / (group + '.plist')
        record = plistlib.loads(path.read_bytes())
        record['users'] = [u for u in record.get('users', []) if u != name] + [name]
        record['groupmembers'] = [g for g in record.get('groupmembers', []) if g != guid] + [guid]
        write_root(path, plistlib.dumps(record, fmt=plistlib.FMT_BINARY), 0o600)


def add_home(template, mount, name, uid=501, gid=20):
    home = mount / 'Users' / name
    home.mkdir(parents=True, exist_ok=True)
    for part in ('Non_localized', 'English.lproj'):
        source = template / USER_TEMPLATE / part
        if source.is_dir():
            copy_tree(source, home)
    (home / '.skipbuddy').touch()
    run(['chown', '-R', f'{uid}:{gid}', str(home)])
    home.chmod(0o750)
    for private in ('Desktop', 'Documents', 'Downloads', 'Library', 'Movies', 'Music', 'Pictures'):
        if (home / private).is_dir():
            (home / private).chmod(0o700)
    permissions = template / USER_TEMPLATE / '__permissions.plist'
    if permissions.is_file():
        for entry in plistlib.loads(permissions.read_bytes()):
            if entry.get('Command') != 'CHMOD':
                continue
            for item in entry.get('Paths', []):
                target = home / item.lstrip('/')
                if target.exists():
                    target.chmod(int(entry['Argument'], 8))


def link_template_directories(mount):
    for relative in READONLY:
        path = mount / relative
        if not path.is_dir() or path.is_symlink():
            continue
        st = os.lstat(path)
        shutil.rmtree(path)
        os.symlink('/' + TEMPLATE + '/' + relative, path)
        os.lchown(path, st.st_uid, st.st_gid)


def remove_volume_logs(mount):
    for name in ('.fseventsd', '.Spotlight-V100'):
        path = mount / name
        for attempt in range(10):
            if not path.exists():
                break
            try:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink()
            except OSError:
                time.sleep(0.2)
        if path.exists():
            print(f'warning: cannot remove {path}', file=sys.stderr)


def link_template_files(mount):
    kept = linked = 0
    for current, _, files in os.walk(mount):
        for name in files:
            path = Path(current) / name
            relative = path.relative_to(mount).as_posix()
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or relative.startswith(KEEP):
                kept += int(stat.S_ISREG(st.st_mode))
                continue
            path.unlink()
            os.symlink('/' + TEMPLATE + '/' + relative, path)
            os.lchown(path, st.st_uid, st.st_gid)
            linked += 1
    return kept, linked


def add_keyboard_types(mount, entries):
    types = {}
    for entry in entries:
        key, _, value = entry.partition('=')
        if not value.isdigit() or len(key.split('-')) != 3 or not all(part.isdigit() for part in key.split('-')):
            raise SystemExit(f'--keyboard-type {entry}: expected PRODUCT-VENDOR-COUNTRY=TYPE in decimal')
        types[key] = int(value)
    write_root(mount / KEYBOARD_TYPE, plistlib.dumps({'keyboardtype': types}, fmt=plistlib.FMT_XML), 0o644)


def kcpassword(password):
    data = password.encode() + b'\0'
    data += bytes(-len(data) % 12)
    return bytes(b ^ KCPASSWORD_KEY[i % len(KCPASSWORD_KEY)] for i, b in enumerate(data))


def add_auto_login(mount, name, password):
    path = mount / LOGINWINDOW_PREFS
    prefs = plistlib.loads(path.read_bytes()) if path.is_file() else {}
    prefs['autoLoginUser'] = name
    write_root(path, plistlib.dumps(prefs, fmt=plistlib.FMT_BINARY), 0o644)
    write_root(mount / KCPASSWORD, kcpassword(password), 0o600)


def build(args):
    source = Path(args.os_dmg)
    output = Path(args.output)
    if output.exists():
        raise SystemExit(f'refuse to overwrite existing seed: {output}')
    if not 3 <= args.gib <= 1024:
        raise SystemExit('--gib must be in 3..1024')
    output.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='sheng-data-seed-', dir=output.parent))
    print(f'work: {work}', flush=True)
    try:
        os_dir = work / 'os'
        with ro_apfs(source, os_dir):
            template = os_dir / TEMPLATE
            if not (os_dir / 'sbin/launchd').is_file() or not (os_dir / 'usr/share/firmlinks').is_file():
                raise SystemExit('not a macOS IPSW system volume')
            if not template.is_dir():
                raise SystemExit(f'no {TEMPLATE} in the system volume')

            scratch_image = work / 'scratch.cdr'
            scratch_mount = work / 'scratch-mnt'
            with new_apfs(scratch_image, 2048, uuid.uuid4(), scratch_mount) as scratch:
                print('copying System/Library/Templates/Data -> scratch ...', flush=True)
                copy_tree(template, scratch)
                done = scratch / 'private/var/db/.AppleSetupDone'
                done.parent.mkdir(parents=True, exist_ok=True)
                done.touch()
                os.chown(done, 0, 0)
                done.chmod(0o644)
                add_user(scratch / DSLOCAL, args.user, args.password)
                link_template_directories(scratch)
                kept, linked = link_template_files(scratch)
                write_root(scratch / SETUP_SKIP,
                           plistlib.dumps({'SkipSetupItems': SETUP_SKIP_ITEMS}, fmt=plistlib.FMT_XML), 0o644)
                add_home(template, scratch, args.user)
                if args.keyboard_type:
                    add_keyboard_types(scratch, args.keyboard_type)
                if args.auto_login:
                    add_auto_login(scratch, args.user, args.password)
                remove_volume_logs(scratch)
                print(f'linked: kept={kept} files linked={linked}', flush=True)

                seed_image = work / 'data.raw'
                seed_mount = work / 'seed-mnt'
                with new_apfs(seed_image, args.gib * 1024, args.volume_uuid, seed_mount) as seed_mnt:
                    print(f'copying linked scratch -> {args.gib} GiB seed volume ...', flush=True)
                    copy_tree(scratch, seed_mnt)
                    remove_volume_logs(seed_mnt)
                print('seed volume unmounted; packing DBRDISK1 ...', flush=True)
                try:
                    import packed_ramdisk
                except ModuleNotFoundError:
                    sys.path.insert(0, str(Path(__file__).resolve().parent))
                    import packed_ramdisk
                packed = work / 'data.dbr.partial'
                metadata = packed_ramdisk.pack(seed_image, packed)
                meta = packed_ramdisk.inspect(packed)[0]
                if meta['bytes'] != args.gib * 1024**3:
                    raise SystemExit(f'unexpected seed logical size: {meta}')
                os.replace(packed, output)
                print(json.dumps({'output': str(output), 'gib': args.gib, 'volume_uuid': str(args.volume_uuid),
                                  'packed': metadata, 'inspect': meta}, indent=2), flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--os-dmg', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--gib', type=int, default=128)
    parser.add_argument('--volume-uuid', default=SHENG_DATA_UUID)
    parser.add_argument('--user', default='unixnu')
    parser.add_argument('--password', default=os.environ.get('SEED_PASSWORD') or 'password')
    parser.add_argument('--keyboard-type', action='append', default=[
        '20555-6900-0=40', '20565-6900-0=40', '4178-6900-0=40'])
    parser.add_argument('--auto-login', action='store_true')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('run as root: the Data template keeps its owners and uses loop mounts')
    build(args)


if __name__ == '__main__':
    main()
