#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Patch LineageOS for the Galaxy A32 4G: encryption, SELinux enforcing, single-SIM radio, IPv6.

Works on partition images, writes only the 4 KiB blocks that change, and checks
hashes before and after. Every fix stops if the ROM doesn't look as expected.
See README.md for the order of operations.
"""
import argparse, hashlib, json, pathlib, re, shutil, subprocess, sys, tempfile, time, zipfile

HERE = pathlib.Path(__file__).resolve().parent
B = 4096
DEV = {'vendor': '/dev/block/mapper/vendor', 'odm': '/dev/block/mapper/odm', 'boot': '/dev/block/by-name/boot'}
USERDATA = b'/dev/block/platform/bootdevice/by-name/userdata'


class Stop(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Stop(msg)


def sha(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


# ---------------------------------------------------------------- ext4 images

class Ext4:
    """Edits files inside an ext4 image without moving or allocating data blocks."""

    def __init__(self, path):
        self.path = str(path)

    def dbg(self, cmd, write=False):
        r = subprocess.run(['debugfs', *(['-w'] if write else []), '-R', cmd, self.path], capture_output=True)
        return r.stdout

    def size(self, p):
        m = re.search(rb'Size: (\d+)', self.dbg(f'stat {p}'))
        need(m, f'{p}: not found in {self.path}')
        return int(m[1])

    def blocks(self, p):
        bl = [int(x) for x in self.dbg(f'blocks {p}').split()]
        need(bl and len(bl) == -(-self.size(p) // B), f'{p}: unexpected block layout')
        return bl

    def read(self, p):
        n = self.size(p)
        data = self.dbg(f'cat {p}')
        need(len(data) == n, f'{p}: short read')
        return data

    def replace(self, p, new):
        old, bl = self.read(p), self.blocks(p)
        need(len(new) <= len(bl) * B, f'{p}: {len(new)} bytes do not fit in its {len(bl)} blocks')
        # Deduplicated ROMs share blocks between files: writing one would corrupt the other.
        owners = set(re.findall(rb'^\d+\s+(\d+)\s*$', self.dbg('icheck ' + ' '.join(map(str, bl))), re.M))
        need(len(owners) == 1, f'{p}: its blocks are shared with another file')
        padded = new + bytes(len(bl) * B - len(new))
        with open(self.path, 'r+b') as f:
            f.seek(bl[0] * B)
            need(f.read(min(B, len(old))) == old[:B], f'{p}: block map does not match its contents')
            for i, b in enumerate(bl):
                f.seek(b * B)
                f.write(padded[i * B:(i + 1) * B])
        if len(new) != len(old):
            self.dbg(f'sif {p} size {len(new)}', True)
        need(self.read(p) == new, f'{p}: readback differs')

    def label(self, p):
        m = re.search(rb'"?(u:object_r:[a-z0-9_]+:s0)', self.dbg(f'ea_get {p} security.selinux'))
        need(m, f'{p}: no SELinux label')
        return m[1].decode()

    def set_label(self, p, label):
        with tempfile.NamedTemporaryFile() as t:
            t.write(label.encode() + b'\0')
            t.flush()
            self.dbg(f'ea_set -f {t.name} {p} security.selinux', True)
        need(self.label(p) == label, f'{p}: label was not applied')

    def fsck(self):
        r = subprocess.run(['e2fsck', '-fn', self.path], capture_output=True, text=True)
        need(r.returncode == 0, f'e2fsck found problems in {self.path}:\n{r.stdout[-800:]}')


# ---------------------------------------------------------------------- fixes
# Each returns True if it changed the image and False if already applied.

def fix_encryption(img, _):
    """Swap the ROM's unencrypted userdata line for its commented-out encrypted one."""
    changed = False
    for name in ('fstab.mt6769t', 'fstab.mt6768'):
        p = f'/etc/{name}'
        L = img.read(p).split(b'\n')
        on = [i for i, l in enumerate(L) if l.startswith(USERDATA)]
        off = [i for i, l in enumerate(L) if l.startswith(b'#' + USERDATA)]
        need(len(on) == 1, f'{p}: expected one active userdata line, found {len(on)}')
        if b'fileencryption=' in L[on[0]]:
            continue
        need(len(off) == 1 and b'fileencryption=' in L[off[0]] and b'keydirectory=' in L[off[0]],
             f'{p}: no commented encrypted userdata line to enable')
        L[on[0]], L[off[0]] = b'#' + L[on[0]], L[off[0]][1:]
        img.replace(p, b'\n'.join(L))
        changed = True
    return changed


def fix_labels(img, _):
    """Label the HALs the ROM left unlabelled, and register Samsung's hyper service."""
    changed = False
    svc = b'vendor.samsung.hardware.hyper.ISehHyPer/default'
    p = '/etc/selinux/vendor_service_contexts'
    t = img.read(p)
    if svc not in t:
        img.replace(p, t.rstrip(b'\n') + b'\n' + svc + b' u:object_r:hal_hyper_service:s0\n')
        changed = True
    hals = (('vendor.lineage.livedisplay-service.samsung-qcom', 'hal_lineage_livedisplay_sysfs_exec'),
            ('vendor.lineage.touch-service.samsung', 'hal_lineage_touch_default_exec'))
    p = '/etc/selinux/vendor_file_contexts'
    t = img.read(p)
    add = b''.join(f'/(vendor|system/vendor)/bin/hw/{re.escape(n).replace(chr(92) + "-", "-")} u:object_r:{l}:s0\n'.encode()
                   for n, l in hals if re.escape(n).replace('\\-', '-').encode() not in t)
    if add:
        img.replace(p, t.rstrip(b'\n') + b'\n' + add)
        changed = True
    for n, l in hals:
        if img.label(f'/bin/hw/{n}') != f'u:object_r:{l}:s0':
            img.set_label(f'/bin/hw/{n}', f'u:object_r:{l}:s0')
            changed = True
    return changed


def fix_radio(img, _):
    """Default to one SIM, so the phone app doesn't hang waiting for a second radio."""
    p, old, new = '/build.prop', b'persist.radio.multisim.config=dsds\n', b'persist.radio.multisim.config=ss\n'
    t = img.read(p)
    if new in t:
        return False
    need(t.count(old) == 1, f'{p}: multisim default not found')
    img.replace(p, t.replace(old, new) + b'\n' * (len(old) - len(new)))
    return True


IPV6 = b'''
# ignore router IPv6 prefixes on Wi-Fi (bogus ::/64 blocks IPv4)
on property:wlan.driver.status=ok
    write /proc/sys/net/ipv6/conf/wlan0/accept_ra_pinfo 0

on property:sys.boot_completed=1
    write /proc/sys/net/ipv6/conf/wlan0/accept_ra_pinfo 0
'''


def fix_ipv6(img, _):
    """Ignore router-announced IPv6 prefixes on Wi-Fi."""
    p = '/etc/init/wifi.rc'
    t = img.read(p)
    if b'accept_ra_pinfo' in t:
        return False
    # Drop just enough comment lines to keep the file the same size.
    out, freed = [], 0
    for l in t.split(b'\n'):
        if freed < len(IPV6) and l.strip().startswith(b'#'):
            freed += len(l) + 1
        else:
            out.append(l)
    new = b'\n'.join(out).rstrip(b'\n') + b'\n' + IPV6
    img.replace(p, new + b'\n' * max(0, len(t) - len(new)))
    return True


def fix_policy(img, work):
    """Install the policy compiled on the phone by the 'policy' command."""
    pol = work / 'policy.pol'
    need(pol.exists(), "no policy.pol: run the 'policy' command with Android booted first")
    meta = json.loads((work / 'policy.json').read_text())
    p = '/etc/selinux/precompiled_sepolicy'
    for k, v in meta['hashes'].items():
        need(img.read(f'{p}.{k}').decode().strip() == v, f'policy.pol was compiled for a different ROM ({k})')
    new = pol.read_bytes()
    if img.read(p) == new:
        return False
    img.replace(p, new)
    return True


def fix_enforcing(path, _):
    """Remove androidboot.selinux=permissive from the kernel command line."""
    arg = b' androidboot.selinux=permissive'
    with open(path, 'r+b') as f:
        h = f.read(B)
        need(h[:8] == b'ANDROID!', 'boot image: bad header')
        ver = int.from_bytes(h[40:44], 'little')
        need(ver <= 2, f'boot image: header version {ver} is not supported')
        cmd = h[64:576]
        if b'androidboot.selinux' not in cmd:
            return False
        need(cmd.count(arg) == 1, 'boot image: unexpected SELinux argument')
        f.seek(64)
        f.write(cmd.replace(arg, b'') + bytes(len(arg)))
    return True


STAGES = {
    1: [('vendor', 'encryption', fix_encryption), ('vendor', 'labels', fix_labels),
        ('vendor', 'radio', fix_radio), ('vendor', 'ipv6', fix_ipv6)],
    2: [('odm', 'policy', fix_policy), ('boot', 'enforcing', fix_enforcing)],
}


# ------------------------------------------------------------------------ adb

def adb(*a, timeout=300, check=True):
    r = subprocess.run(['adb', *a], capture_output=True, text=True, timeout=timeout)
    need(not check or r.returncode == 0, f'adb {a[0]} failed: {(r.stderr or r.stdout).strip()[-400:]}')
    return r.stdout.strip()


def sh(cmd, **k):
    return adb('shell', cmd, **k)


def state():
    return adb('get-state', check=False, timeout=15)


def phone(want):
    st = state()
    need(st == want, f"phone must be in '{want}' mode, adb says '{st or 'not connected'}'")
    if want == 'device':
        adb('root', check=False)
        time.sleep(3)
        adb('wait-for-device', timeout=30)
    need(sh('id -u') == '0', 'no root adb (enable Rooted debugging, or use TWRP)')
    need(sh('getprop ro.boot.bootloader').startswith('A325'), 'this is not a Galaxy A32 4G')


def dev_sha(part):
    return sh(f'sha256sum {DEV[part]}')[:64]


# ------------------------------------------------------------------- commands

def cmd_extract(a):
    """ROM zip -> images, for testing a new ROM without a phone."""
    a.work.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(a.zip) as z:
        (a.work / 'boot.img').write_bytes(z.read('boot.img'))
        for p in ('vendor', 'odm'):
            lines = z.read(f'{p}.transfer.list').decode().split('\n')[4:]
            with z.open(f'{p}.new.dat.br') as src, open(a.work / f'{p}.img', 'wb') as out:
                pr = subprocess.Popen(['brotli', '-dc'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                import threading
                def feed():
                    shutil.copyfileobj(src, pr.stdin)
                    pr.stdin.close()
                t = threading.Thread(target=feed)
                t.start()
                top = 0
                for l in lines:
                    if not l.strip():
                        continue
                    op, _, rng = l.partition(' ')
                    r = list(map(int, rng.split(',')))[1:]
                    need(op in ('new', 'erase', 'zero'), f'{p}: unsupported transfer command {op}')
                    for s, e in zip(r[::2], r[1::2]):
                        top = max(top, e)
                        if op == 'new':
                            out.seek(s * B)
                            data = pr.stdout.read((e - s) * B)
                            need(len(data) == (e - s) * B, f'{p}: truncated data')
                            out.write(data)
                extra = pr.stdout.read(1)
                t.join()
                need(pr.wait() == 0 and not extra, f'{p}: brotli data does not match the transfer list')
                out.truncate(top * B)
            print(f'{p}.img', sha(a.work / f'{p}.img'))


def cmd_pull(a):
    """Copy the live partitions a stage needs, straight from the phone (TWRP)."""
    phone('recovery')
    a.work.mkdir(parents=True, exist_ok=True)
    for p in sorted({p for p, _, _ in STAGES[a.stage]}):
        out = a.work / f'{p}.img'
        adb('pull', DEV[p], str(out), timeout=900)
        need(sha(out) == dev_sha(p), f'{p}: copy does not match the phone')
        print(f'{p}: pulled and verified')


def cmd_policy(a):
    """Compile the SELinux policy on the phone (Android booted)."""
    phone('device')
    a.work.mkdir(parents=True, exist_ok=True)
    t = '/data/local/tmp/a32fix'
    sh(f'rm -rf {t}; mkdir -p {t}')
    try:
        adb('push', str(HERE / 'sepolicy/compile.sh'), str(HERE / 'sepolicy/a32-fixes.cil'), t)
        r = subprocess.run(['adb', 'shell', f'sh {t}/compile.sh {t}/a32-fixes.cil {t}/out.pol 2>&1'],
                           capture_output=True, text=True, timeout=600)
        print(r.stdout.strip()[-3000:])
        need(r.returncode == 0, 'policy did not compile: the ROM policy changed, adjust a32-fixes.cil')
        adb('pull', f'{t}/out.pol', str(a.work / 'policy.pol'))
        need(sh(f'sha256sum {t}/out.pol')[:64] == sha(a.work / 'policy.pol'), 'policy copy does not match')
        # Tie the result to this ROM: init only uses a precompiled policy when these match.
        src = {'plat_sepolicy_and_mapping.sha256': '/system', 'system_ext_sepolicy_and_mapping.sha256': '/system_ext',
               'product_sepolicy_and_mapping.sha256': '/product'}
        h = {k: sh(f'cat {d}/etc/selinux/{k}') for k, d in src.items()}
        (a.work / 'policy.json').write_text(json.dumps({'rom': sh('getprop ro.lineage.version'), 'hashes': h}, indent=1))
    finally:
        sh(f'rm -rf {t}', check=False)
    print('policy.pol', sha(a.work / 'policy.pol'))


def cmd_build(a):
    """Patch copies of the images and work out which blocks changed."""
    out = a.work / f'stage{a.stage}'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    man = {}
    for part in dict.fromkeys(p for p, _, _ in STAGES[a.stage]):
        src, new = a.work / f'{part}.img', out / f'{part}.patched.img'
        need(src.exists(), f"{src} missing: run 'pull' first")
        subprocess.run(['cp', '--reflink=auto', str(src), str(new)], check=True)
        target = new if part == 'boot' else Ext4(new)
        for p, name, fn in STAGES[a.stage]:
            if p == part:
                print(f'  {name:<11}', 'applied' if fn(target, a.work) else 'already present')
        if part != 'boot':
            target.fsck()
        runs = []
        with open(src, 'rb') as f, open(new, 'rb') as g, open(out / f'{part}.old', 'wb') as fo, open(out / f'{part}.new', 'wb') as fn_:
            i = 0
            while True:
                x, y = f.read(B), g.read(B)
                if not x and not y:
                    break
                need(len(x) == len(y) == B, f'{part}: image size changed')
                if x != y:
                    fo.write(x)
                    fn_.write(y)
                    if runs and runs[-1][0] + runs[-1][1] == i:
                        runs[-1][1] += 1
                    else:
                        runs.append([i, 1])
                i += 1
        man[part] = {'before': sha(src), 'after': sha(new), 'size': src.stat().st_size, 'runs': runs}
        print(f"{part}: {sum(n for _, n in runs)} of {man[part]['size'] // B} blocks change, result {man[part]['after'][:16]}")
        if not a.keep:
            new.unlink()
    (out / 'manifest.json').write_text(json.dumps(man, indent=1))


def cmd_apply(a):
    """Write the changed blocks in TWRP. --undo puts the previous ones back."""
    out = a.work / f'stage{a.stage}'
    need((out / 'manifest.json').exists(), "nothing built: run 'build' first")
    man = json.loads((out / 'manifest.json').read_text())
    src, start, end = ('old', 'after', 'before') if a.undo else ('new', 'before', 'after')
    phone('recovery')
    sh('umount /vendor /odm 2>/dev/null; true')
    todo = []
    # Check every partition before writing to any of them.
    for part, m in man.items():
        now = dev_sha(part)
        if now == m[end]:
            print(f'{part}: already done')
            continue
        need(now == m[start], f'{part}: contents differ from what this patch was built for, nothing written')
        need(int(sh(f'blockdev --getsize64 {DEV[part]}')) == m['size'], f'{part}: size differs, nothing written')
        todo.append(part)
    for part in todo:
        m, f = man[part], out / f'{part}.{src}'
        sh('mkdir -p /tmp/a32fix')
        adb('push', str(f), f'/tmp/a32fix/{f.name}')
        need(sh(f'sha256sum /tmp/a32fix/{f.name}')[:64] == sha(f), f'{part}: upload corrupted, not written')
        script, skip = [f'set -e; blockdev --setrw {DEV[part]}'], 0
        for blk, n in m['runs']:
            script.append(f'dd if=/tmp/a32fix/{f.name} of={DEV[part]} bs={B} skip={skip} seek={blk} count={n} conv=notrunc 2>/dev/null')
            skip += n
        script.append('sync; echo 3 > /proc/sys/vm/drop_caches')
        sf = out / f'{part}.{src}.sh'
        sf.write_text('\n'.join(script) + '\n')
        adb('push', str(sf), f'/tmp/a32fix/{sf.name}')
        sh(f'sh /tmp/a32fix/{sf.name}')
        need(dev_sha(part) == m[end], f"{part}: WRITE DID NOT VERIFY. Do not reboot; restore {part} from your backup.")
        print(f'{part}: written and verified')


def cmd_check(a):
    """Health check with Android booted and unlocked."""
    phone('device')
    bad = 0

    def show(ok, name, detail):
        nonlocal bad
        bad += ok is False
        print({True: ' ok  ', False: 'FAIL ', None: ' --  '}[ok], f'{name:<12}', detail)

    g = lambda p: sh(f'getprop {p}')
    show(g('ro.crypto.state') == 'encrypted' and g('ro.crypto.metadata.enabled') == 'true', 'encryption',
         f"{g('ro.crypto.state')}, {g('ro.crypto.type')}, metadata={g('ro.crypto.metadata.enabled')}")
    show(sh('getenforce') == 'Enforcing' and 'permissive' not in sh('cat /proc/cmdline'), 'selinux', sh('getenforce'))
    n = int(sh("logcat -d -b events | grep am_proc_start | grep -c com.android.phone, ; true") or 0)
    show(n <= 2, 'phone app', f'{n} start(s) in the log; many means it is crash-looping')
    show(bool(g('gsm.version.baseband')), 'baseband', g('gsm.version.baseband') or 'missing')
    digits = len(re.findall(r'\d\.', sh('service call iphonesubinfo 1 s16 com.android.shell')))
    show(digits == 15, 'IMEI', f'{digits} digits (value not shown)')
    sim = g('gsm.sim.state')
    show(True if sim.startswith('LOADED') else None, 'SIM', f"{sim or 'unknown'}, network {g('gsm.network.type') or 'none'}")
    up = sh("ip -4 addr show wlan0 | grep -c 'inet ' ; true") == '1'
    pin = sh('cat /proc/sys/net/ipv6/conf/wlan0/accept_ra_pinfo')
    bogus = sh("dumpsys connectivity trafficcontroller | grep -c 'remoteAddress=::/64}' ; true")
    show(pin == '0' and bogus == '0', 'ipv6', f"prefixes {'ignored' if pin == '0' else 'ACCEPTED'}, IPv4 blocked as local: {'no' if bogus == '0' else 'YES'}"
         + ('' if up else ' (Wi-Fi not connected)'))
    show(g('persist.vendor.recovery_update') == 'false' or None, 'recovery', 'TWRP kept' if g('persist.vendor.recovery_update') == 'false'
         else 'the ROM will overwrite TWRP at boot; see README')
    need(not bad, f'{bad} check(s) failed')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, fn in (('extract', cmd_extract), ('pull', cmd_pull), ('policy', cmd_policy), ('build', cmd_build),
                     ('apply', cmd_apply), ('check', cmd_check)):
        p = sub.add_parser(name, help=fn.__doc__)
        p.set_defaults(fn=fn)
        if name == 'extract':
            p.add_argument('zip', type=pathlib.Path)
        if name in ('pull', 'build', 'apply'):
            p.add_argument('stage', type=int, choices=STAGES)
        if name != 'check':
            p.add_argument('work', type=pathlib.Path, help='working folder, e.g. work/')
        if name == 'build':
            p.add_argument('--keep', action='store_true', help='keep the full patched images')
        if name == 'apply':
            p.add_argument('--undo', action='store_true')
    a = ap.parse_args()
    try:
        a.fn(a)
    except Stop as e:
        sys.exit(f'STOPPED: {e}')
    except subprocess.TimeoutExpired as e:
        sys.exit(f'STOPPED: timed out: {" ".join(e.cmd[:3])}')


if __name__ == '__main__':
    main()
