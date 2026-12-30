#!/usr/bin/env python3
"""Cross-platform device writer for the S918B (S918BXXSAFZF5 -> S918BXXS8DYI3) unlock.

Commands:
  prepare      locked F5: backup, toolsfv with driver, Kparam, sqt, reboot user_quefi_quest
  unlock       after reboot: write toolsfv without Odin, install latch, reboot
  without-odin write toolsfv without Odin
  with-odin    write full toolsfv with Odin

Works on macOS, Linux and Windows (Python 3.10+, adb in PATH).
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
BACKUP = ROOT / "backup"

UEFI_STOCK_SHA = "69dac88a2fd78c11d2c358a456716f61314f98bf03d204cd5a072aae03e908ff"
CXGA_5M_SHA = "9f6c67fc14e2843a19bee9e46d8a2ec6e0414e871c369c16f18249a7e3b6394b"
TOOLS_MIN_SHA = "8126b0272155e1dfce3adf27ea2da0cb1a9fd7da9fe585f4211222f3abc894e4"
TOOLS_FULL_SHA = "aef3ee9c84a6ff6d17117c8ab926847dd7a9e2cafa4518b56beff9f907c2e0af"
VARSTORE_SHA = "10225d48e0c236d275cf709c4b77cee90d7323f130caeea3c1636a7d304e1677"


def fail(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    raise SystemExit(1)


def warn(msg):
    print(f"WARN: {msg}", file=sys.stderr)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest_hash(name):
    manifest = OUT / "SHA256SUMS"
    if not manifest.is_file():
        return None
    for line in manifest.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].lstrip("*") == name:
            return parts[0].lower()
    return None


def need(path, want, what, allow_manifest=False):
    path = Path(path)
    if not path.is_file():
        fail(f"missing {what}: {path} (run: python3 build.py)")
    got = sha(path)
    if got == want:
        return
    if allow_manifest and manifest_hash(path.name) == got:
        warn(f"{what} matches local build hash {got}, not reference {want}")
        return
    fail(f"{what} sha256 mismatch: {got} != {want}")


def run_capture(args, binary=False):
    r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if binary:
        return r.stdout
    return r.stdout.decode("utf-8", "replace").replace("\r", "")


def adb_shell_capture(command):
    return run_capture(["adb", "shell", command])


def require_adb():
    if shutil.which("adb") is None:
        fail("adb not found")
    out = run_capture(["adb", "devices"])
    n = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            n += 1
    if n != 1:
        fail(f"need exactly one online adb device, found {n}")


def prop(name):
    out = adb_shell_capture(f"getprop {name}")
    lines = out.splitlines()
    return lines[0] if lines else ""


def require_model():
    m = prop("ro.product.model")
    if m != "SM-S918B":
        fail(f"unexpected model '{m}', expected SM-S918B")


def require_root():
    require_adb()
    out = run_capture(["adb", "shell", "su -c 'id'"])
    if "uid=0" not in out:
        fail("no root via 'su -c id'")


def require_battery():
    out = adb_shell_capture("dumpsys battery")
    bat = None
    for line in out.splitlines():
        if " level:" in line:
            parts = line.split(":")
            if len(parts) >= 2:
                digits = re.sub(r"[^0-9]", "", parts[1])
                if digits:
                    bat = int(digits)
            break
    if bat is not None and bat < 50 and os.environ.get("ALLOW_LOW_BATTERY", "0") != "1":
        fail(f"battery {bat}% is below 50%; charge first (or set ALLOW_LOW_BATTERY=1)")


def require_space():
    out = adb_shell_capture("df -k /data/local/tmp")
    lines = out.splitlines()
    avail = None
    if len(lines) >= 2:
        parts = lines[1].split()
        if len(parts) >= 4:
            try:
                avail = int(parts[3])
            except ValueError:
                avail = None
    if avail is not None and avail < 20000 and os.environ.get("ALLOW_LOW_SPACE", "0") != "1":
        fail(f"only {avail} KiB free in /data/local/tmp; need at least 20 MiB")


def read_part_to(part, out_path, blocks):
    cmd = f"su -c 'dd if=/dev/block/by-name/{part} bs=4096 count={blocks} 2>/dev/null'"
    r = subprocess.run(["adb", "exec-out", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    data = r.stdout
    want = blocks * 4096
    if r.returncode != 0 or len(data) != want:
        fail(f"short read {part}: {len(data)} != {want}")
    Path(out_path).write_bytes(data)


def push_verify(src, dst):
    src = Path(src)
    want = sha(src)
    r = subprocess.run(["adb", "push", str(src), dst], stdout=subprocess.DEVNULL)
    if r.returncode != 0:
        fail(f"adb push failed: {src}")
    out = adb_shell_capture(f"sha256sum {dst} 2>/dev/null")
    parts = out.split()
    got = parts[0] if parts else ""
    if got != want:
        fail(f"remote sha mismatch for {dst}")


def dd_write(part, remote, blocks):
    cmd = f"su -c 'dd if={remote} of=/dev/block/by-name/{part} bs=4096 count={blocks} conv=fsync'"
    r = subprocess.run(["adb", "shell", cmd])
    if r.returncode != 0:
        fail(f"dd failed for {part}")
    subprocess.run(["adb", "shell", "su -c 'sync'"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["adb", "shell", f"su -c 'rm -f {remote}'"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_toolsfv_checked(tmp, file_path, blocks, tag):
    before_path = tmp / "tv_before.img"
    after_path = tmp / "tv_after.img"
    read_part_to("toolsfv", before_path, 512)
    push_verify(file_path, f"/data/local/tmp/{tag}.bin")
    dd_write("toolsfv", f"/data/local/tmp/{tag}.bin", blocks)
    read_part_to("toolsfv", after_path, 512)
    before = before_path.read_bytes()
    after = after_path.read_bytes()
    new = Path(file_path).read_bytes()
    if len(before) != 0x200000 or len(after) != 0x200000:
        fail("toolsfv read size mismatch")
    n = len(new)
    if len(new) != blocks * 4096:
        fail("toolsfv image size mismatch")
    if after[:n] != new:
        fail("toolsfv prefix mismatch")
    if after[n:] != before[n:]:
        fail("toolsfv tail changed")
    print(f"PASS: toolsfv written ({blocks} blocks), tail preserved")


def set_kparam_dmid(tmp):
    print("== Kparam = DMID ==")
    cmd = "su -c 'dd if=/dev/block/by-name/param bs=4096 skip=2304 count=1 2>/dev/null'"
    r = subprocess.run(["adb", "exec-out", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    d = r.stdout
    if r.returncode != 0 or len(d) != 4096:
        fail("short Kparam read")
    magic = d[:4]
    print("Kparam before:", magic)
    if magic == b"DLOW":
        new = b"DMID" + d[4:]
    elif magic == b"DMID":
        new = d
    else:
        fail(f"unexpected Kparam magic: {magic!r}")
    if new != d:
        new_path = tmp / "kp_new.bin"
        new_path.write_bytes(new)
        push_verify(new_path, "/data/local/tmp/unlock_kparam.bin")
        cmd = ("su -c 'dd if=/data/local/tmp/unlock_kparam.bin of=/dev/block/by-name/param "
               "bs=4096 seek=2304 count=1 conv=fsync'")
        r = subprocess.run(["adb", "shell", cmd])
        if r.returncode != 0:
            fail("dd failed for param Kparam")
        subprocess.run(["adb", "shell", "su -c 'sync'"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["adb", "shell", "su -c 'rm -f /data/local/tmp/unlock_kparam.bin'"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        rb = subprocess.run(
            ["adb", "exec-out", "su -c 'dd if=/dev/block/by-name/param bs=4096 skip=2304 count=1 2>/dev/null'"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout
        if rb != new:
            fail("Kparam readback mismatch")


def get_sqt():
    out = adb_shell_capture("su -c 'getprop persist.sqt.activated'")
    return out.replace("\r", "").replace("\n", "")


def set_sqt_activated():
    print("== persist.sqt.activated = true ==")
    sqt = get_sqt()
    if sqt != "true":
        subprocess.run(["adb", "shell", "su -c 'setprop persist.sqt.activated true'"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sqt = get_sqt()
    if sqt != "true":
        subprocess.run(["adb", "shell", "su -c '/data/adb/ksu/bin/resetprop -p persist.sqt.activated true'"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sqt = get_sqt()
    if sqt != "true":
        fail("persist.sqt.activated != true")


def install_quest_latch(tmp):
    print("== quest_param latch ==")
    param_before = BACKUP / "param_before_latch.img"
    logfs_before = BACKUP / "logfs_before_latch.img"
    read_part_to("param", param_before, 2560)
    read_part_to("logfs", logfs_before, 16384)
    print(f"saved {param_before} and {logfs_before}")

    qsize = 0x1e8
    p0 = param_before.read_bytes()
    if len(p0) != 2560 * 4096:
        fail("bad param backup size")
    q = bytearray(p0[0x800000:0x800000 + qsize])
    if len(q) != qsize:
        fail("bad qparam size")
    struct.pack_into("<I", q, 0, 1)
    for off, val in [(0x28, 5), (0x2c, 0), (0x30, 0), (0x34, 0xFFFFFFFF),
                     (0x38, 0), (0x3c, 0), (0x13c, 0)]:
        struct.pack_into("<I", q, off, val)
    q = bytes(q)
    p1 = bytearray(p0)
    p1[0x800000:0x800000 + qsize] = q
    if p1[0x900000:0x900004] == b"DLOW":
        p1[0x900000:0x900004] = b"DMID"
    if p1[0x900000:0x900004] != b"DMID":
        fail("Kparam is not DMID")
    pd = [i for i in range(len(p0)) if p0[i] != p1[i]]
    if not all(0x800000 <= i < 0x8001e8 or 0x900000 <= i < 0x900004 for i in pd):
        fail("unexpected param diff outside qparam/Kparam")

    d0 = logfs_before.read_bytes()
    if len(d0) != 16384 * 4096:
        fail("bad logfs backup size")
    bps = struct.unpack_from("<H", d0, 11)[0]
    spc = d0[13]
    res = struct.unpack_from("<H", d0, 14)[0]
    nfats = d0[16]
    root_ents = struct.unpack_from("<H", d0, 17)[0]
    fatsz = struct.unpack_from("<H", d0, 22)[0]
    if not (bps and spc and res and nfats and root_ents and fatsz):
        fail("invalid logfs boot sector")
    root_off = (res + nfats * fatsz) * bps
    root_sectors = (root_ents * 32 + bps - 1) // bps
    data_off = (res + nfats * fatsz + root_sectors) * bps
    cluster_size = bps * spc

    def lfn_chars(e):
        raw = e[1:11] + e[14:26] + e[28:32]
        out = []
        for i in range(0, len(raw), 2):
            c = struct.unpack_from("<H", raw, i)[0]
            if c in (0, 0xFFFF):
                break
            out.append(chr(c))
        return "".join(out)

    lfn = []
    found = None
    for i in range(root_ents):
        off = root_off + i * 32
        e = d0[off:off + 32]
        if len(e) < 32:
            break
        if e[0] == 0:
            break
        if e[0] == 0xE5:
            lfn = []
            continue
        attr = e[11]
        if attr == 0x0F:
            lfn.append((e[0] & 0x1F, lfn_chars(e)))
            continue
        short = e[:8].decode("ascii", "replace").rstrip() + "." + e[8:11].decode("ascii", "replace").rstrip()
        short = short.rstrip(".")
        long_name = "".join(x[1] for x in sorted(lfn, key=lambda x: x[0])) if lfn else None
        lfn = []
        if (long_name and long_name.lower() == "quest_param") or short == "QUEST_~1":
            size = struct.unpack_from("<I", e, 28)[0]
            cluster = struct.unpack_from("<H", e, 26)[0]
            found = (off, size, cluster)
            break
    if not found:
        fail("quest_param not found in logfs")
    off, size, cluster = found
    if not (cluster >= 2 and cluster_size >= qsize):
        fail("bad quest_param cluster")
    coff = data_off + (cluster - 2) * cluster_size
    if coff + qsize > len(d0):
        fail("quest_param outside logfs")
    d1 = bytearray(d0)
    d1[coff:coff + qsize] = q
    struct.pack_into("<I", d1, off + 28, qsize)
    allowed = set(range(off + 28, off + 32)) | set(range(coff, coff + qsize))
    ld = [i for i in range(len(d0)) if d0[i] != d1[i]]
    if not all(i in allowed for i in ld):
        fail("unexpected logfs diff outside quest_param")

    def blocks(a, b):
        return [i // 4096 for i in range(0, len(a), 4096) if a[i:i + 4096] != b[i:i + 4096]]

    pb = blocks(p0, p1)
    lb = blocks(d0, d1)
    for name, img, bl in [("param", p1, pb), ("logfs", d1, lb)]:
        for b in bl:
            (tmp / f"{name}_blk{b}.bin").write_bytes(bytes(img[b * 4096:(b + 1) * 4096]))
    print("param changed blocks:", pb)
    print("logfs changed blocks:", lb)

    for part, bl in [("param", pb), ("logfs", lb)]:
        for blk in bl:
            f = tmp / f"{part}_blk{blk}.bin"
            remote = f"/data/local/tmp/ql_{part}_{blk}.bin"
            push_verify(f, remote)
            cmd = f"su -c 'dd if={remote} of=/dev/block/by-name/{part} bs=4096 seek={blk} count=1 conv=fsync'"
            r = subprocess.run(["adb", "shell", cmd])
            if r.returncode != 0:
                fail(f"dd failed: {part} block {blk}")
            subprocess.run(["adb", "shell", "su -c 'sync'"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["adb", "shell", f"su -c 'rm -f {remote}'"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cmd = f"su -c 'dd if=/dev/block/by-name/{part} bs=4096 skip={blk} count=1 2>/dev/null'"
            rb = subprocess.run(["adb", "exec-out", cmd], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL).stdout
            if rb != f.read_bytes():
                fail(f"readback mismatch: {part} block {blk}")
    print("PASS: latch written")


def backup_nonempty():
    if not BACKUP.exists():
        return False
    if BACKUP.is_dir():
        return any(BACKUP.iterdir())
    return True


def reboot(args=()):
    r = subprocess.run(["adb", "reboot", *args])
    if r.returncode != 0:
        fail("adb reboot failed")


def cmd_hint(sub):
    if os.name == "nt":
        return f"python unlock.py {sub}"
    return f"bash unlock.sh {sub}"


def cmd_prepare():
    need(OUT / "uefi_cxga_5m.img", CXGA_5M_SHA, "uefi_cxga_5m.img")
    need(OUT / "toolsfv_unlock.bin", TOOLS_MIN_SHA, "toolsfv_unlock.bin", allow_manifest=True)
    need(OUT / "uefivarstore_linuxloader.img", VARSTORE_SHA, "uefivarstore_linuxloader.img", allow_manifest=True)
    require_adb()
    require_root()
    require_model()
    require_battery()
    require_space()
    bl = prop("ro.boot.bootloader")
    locked = prop("ro.boot.flash.locked")
    dev = prop("ro.boot.vbmeta.device_state")
    vbs = prop("ro.boot.verifiedbootstate")
    print(f"bootloader={bl} locked={locked} devstate={dev} vbs={vbs}")
    if "S918BXXSAFZF5" not in bl:
        fail("expected locked F5 bootloader S918BXXSAFZF5")
    if locked != "1":
        fail(f"flash.locked={locked}, expected 1")
    if dev != "locked":
        fail(f"vbmeta.device_state={dev}, expected locked")
    if backup_nonempty() and os.environ.get("OVERWRITE_BACKUP", "0") != "1":
        fail(f"{BACKUP} already exists; move it or set OVERWRITE_BACKUP=1")
    BACKUP.mkdir(parents=True, exist_ok=True)
    print("== backup partitions ==")
    props_lines = [
        f"date={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"model={prop('ro.product.model')}",
        f"fingerprint={prop('ro.build.fingerprint')}",
        f"bootloader={bl}",
        f"flash.locked={locked}",
        f"vbmeta.device_state={dev}",
        f"verifiedbootstate={vbs}",
        f"ulcnt={prop('ro.boot.ulcnt')}",
        f"warranty_bit={prop('ro.boot.warranty_bit')}",
    ]
    (BACKUP / "device_props.txt").write_text("\n".join(props_lines) + "\n")
    for part, blocks in [("uefi", 1280), ("toolsfv", 512), ("uefivarstore", 128),
                         ("persistent", 128), ("devinfo", 1), ("misc", 256),
                         ("param", 2560), ("abl", 1024)]:
        print(f"  {part}")
        read_part_to(part, BACKUP / f"{part}.img", blocks)
    sums = []
    for f in sorted(BACKUP.glob("*.img")):
        sums.append(f"{sha(f)}  {f.name}")
    (BACKUP / "SHA256SUMS").write_text("\n".join(sums) + ("\n" if sums else ""))
    h_uefi = sha(BACKUP / "uefi.img")
    if h_uefi != UEFI_STOCK_SHA:
        fail(f"live uefi is not stock S918BXXSAFZF5 ({h_uefi}); refusing to write")

    with tempfile.TemporaryDirectory(prefix="unlock.") as td:
        tmp = Path(td)
        print("== write uefi + toolsfv + uefivarstore ==")
        push_verify(OUT / "uefi_cxga_5m.img", "/data/local/tmp/unlock_uefi.img")
        dd_write("uefi", "/data/local/tmp/unlock_uefi.img", 1280)
        tmp_rb = BACKUP / ".uefi_rb.img"
        read_part_to("uefi", tmp_rb, 1280)
        if sha(tmp_rb) != CXGA_5M_SHA:
            fail("uefi readback mismatch")
        tmp_rb.unlink(missing_ok=True)

        write_toolsfv_checked(tmp, OUT / "toolsfv_unlock.bin", 147, "unlock_prepare_toolsfv")

        push_verify(OUT / "uefivarstore_linuxloader.img", "/data/local/tmp/unlock_varstore.img")
        dd_write("uefivarstore", "/data/local/tmp/unlock_varstore.img", 128)
        read_part_to("uefivarstore", tmp_rb, 128)
        if sha(tmp_rb) != sha(OUT / "uefivarstore_linuxloader.img"):
            fail("uefivarstore readback mismatch")
        tmp_rb.unlink(missing_ok=True)
        set_kparam_dmid(tmp)
        set_sqt_activated()
        print("PASS: prepare written")
        print(f"Rebooting with user_quefi_quest. After Android boots, run: {cmd_hint('unlock')}")
        reboot(["user_quefi_quest"])


def cmd_unlock():
    need(OUT / "toolsfv_unlock.bin", TOOLS_MIN_SHA, "toolsfv_unlock.bin", allow_manifest=True)
    require_adb()
    require_root()
    require_model()
    require_battery()
    require_space()
    bl = prop("ro.boot.bootloader")
    locked = prop("ro.boot.flash.locked")
    dev = prop("ro.boot.vbmeta.device_state")
    print(f"bootloader={bl} locked={locked} devstate={dev}")
    if "S918BXXS8DYI3" not in bl:
        fail("expected DYI3 bootloader")
    if locked != "1":
        fail(f"flash.locked={locked}, expected 1 (run prepare first)")
    if dev != "locked":
        fail(f"vbmeta.device_state={dev}, expected locked")
    if not BACKUP.is_dir():
        fail("missing backup dir: run prepare first")
    with tempfile.TemporaryDirectory(prefix="unlock.") as td:
        tmp = Path(td)
        read_part_to("uefi", tmp / "uefi_live.img", 1280)
        if sha(tmp / "uefi_live.img") != CXGA_5M_SHA:
            fail("live uefi is not CXGA; run prepare first")
        (tmp / "uefi_live.img").unlink()

        print("== toolsfv with driver, without Odin ==")
        write_toolsfv_checked(tmp, OUT / "toolsfv_unlock.bin", 147, "unlock_min_toolsfv")

        print("== verify Kparam and persist.sqt ==")
        cmd = "su -c 'dd if=/dev/block/by-name/param bs=4096 skip=2304 count=1 2>/dev/null'"
        r = subprocess.run(["adb", "exec-out", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if r.returncode != 0 or len(r.stdout) != 4096 or r.stdout[:4] != b"DMID":
            fail("Kparam is not DMID; run prepare first")
        print("PASS: Kparam = DMID")
        sqt = get_sqt()
        if sqt != "true":
            fail(f"persist.sqt.activated={sqt}, expected true; run prepare first")

        install_quest_latch(tmp)
        hint = cmd_hint("with-odin")
        print(f"""
Rebooting to Android. Open Settings -> Developer options and enable
OEM unlocking. The option appears there.

Then do the standard Device Unlock Mode steps used before One UI 8:
power off, hold Vol Up + Vol Down while connecting USB, then confirm
the unlock on screen.

After the setup wizard the phone is unlocked. To restore full toolsfv with
Odin later, enable USB debugging, get root and run:
  {hint}""")
        reboot()


def cmd_without_odin():
    need(OUT / "toolsfv_unlock.bin", TOOLS_MIN_SHA, "toolsfv_unlock.bin", allow_manifest=True)
    require_adb()
    require_root()
    require_model()
    require_battery()
    require_space()
    locked = prop("ro.boot.flash.locked")
    prop("ro.boot.vbmeta.device_state")
    if locked not in ("0", "1"):
        fail(f"unexpected flash.locked={locked}")
    with tempfile.TemporaryDirectory(prefix="unlock.") as td:
        tmp = Path(td)
        write_toolsfv_checked(tmp, OUT / "toolsfv_unlock.bin", 147, "unlock_min_toolsfv")
        print("PASS: toolsfv without Odin written. Rebooting.")
        reboot()


def cmd_with_odin():
    need(OUT / "toolsfv_unlock_full.bin", TOOLS_FULL_SHA, "toolsfv_unlock_full.bin", allow_manifest=True)
    require_adb()
    require_root()
    require_model()
    require_battery()
    require_space()
    locked = prop("ro.boot.flash.locked")
    dev = prop("ro.boot.vbmeta.device_state")
    prop("ro.boot.verifiedbootstate")
    if locked != "0":
        fail(f"flash.locked={locked}, expected 0")
    if dev != "unlocked":
        fail(f"vbmeta.device_state={dev}, expected unlocked")
    cmd = "su -c 'dd if=/dev/block/by-name/param bs=4 count=1 2>/dev/null'"
    r = subprocess.run(["adb", "exec-out", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p0 = int.from_bytes(r.stdout[:4], "little") if len(r.stdout) == 4 else None
    if p0 != 0:
        fail(f"param[0:4]={p0 if p0 is not None else '?'}, expected 0 "
             "(boot Android once so the driver can clear it)")
    with tempfile.TemporaryDirectory(prefix="unlock.") as td:
        tmp = Path(td)
        write_toolsfv_checked(tmp, OUT / "toolsfv_unlock_full.bin", 203, "unlock_full_toolsfv")
        print("PASS: full toolsfv written (Odin enabled). Rebooting.")
        reboot()


USAGE = """usage: python3 unlock.py <command>
       (or: bash unlock.sh <command> on macOS/Linux)

  prepare   on locked F5 with root: backup, write toolsfv with driver, Kparam, sqt, reboot
  unlock        after reboot: write toolsfv without Odin, install latch, reboot
  without-odin  write toolsfv without Odin
  with-odin     write full toolsfv with Odin"""


def main():
    try:
        sys.stdout.reconfigure(line_buffering=True, errors="replace")
        sys.stderr.reconfigure(line_buffering=True, errors="replace")
    except Exception:
        pass
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "prepare":
        cmd_prepare()
    elif cmd == "unlock":
        cmd_unlock()
    elif cmd == "without-odin":
        cmd_without_odin()
    elif cmd == "with-odin":
        cmd_with_odin()
    else:
        print(USAGE)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
