#!/usr/bin/env python3
"""Build all files needed for the SM-S918B unlock chain.

Reads official Samsung BL packages and a stock uefivarstore dump from inputs/,
compiles the two DXE drivers from src/, and writes four files into out/:

  uefi_cxga_5m.img
  toolsfv_unlock.bin
  toolsfv_unlock_full.bin
  uefivarstore_linuxloader.img

Requires: Python 3, lz4, clang (aarch64-pc-win32-coff), lld-link.
"""
import hashlib
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
INPUTS = ROOT / "inputs"
OUT = ROOT / "out"

# Official input hashes
CXGA_UEFI_SHA = "266d11183c69ba58303330b05bcab7938ec4fb6adb54ff3b1e39a1012d1d5d6e"
DYI3_ABL_SHA = "fd41929a6db6fc890d5b0d72fd76ec346a907d2f64a70db42b0e9b905119e6c9"
CXGA_5M_SHA = "9f6c67fc14e2843a19bee9e46d8a2ec6e0414e871c369c16f18249a7e3b6394b"

# Output reference hashes (driver-dependent ones depend on clang/lld version)
TOOLS_MIN_SHA = "8126b0272155e1dfce3adf27ea2da0cb1a9fd7da9fe585f4211222f3abc894e4"
TOOLS_FULL_SHA = "aef3ee9c84a6ff6d17117c8ab926847dd7a9e2cafa4518b56beff9f907c2e0af"
VARSTORE_SHA = "10225d48e0c236d275cf709c4b77cee90d7323f130caeea3c1636a7d304e1677"
STOCK_VARSTORE_SHA = "b3c434fb5470fe13811317eca3b961d3f30d04b12cf57f8d50964a85e7cf96df"

FS_GUID = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
TOOLS_FV_GUID = uuid.UUID("c4be3b58-1c19-4881-b101-8d02fce6708b")
BOOTVOL_GUID = uuid.UUID("046fae99-cf2e-49ed-a6a8-a1488b7e80d3")
REAL_FILE_GUID = uuid.UUID("5d1c3a52-7e0b-4c0e-9a41-2f6b8d93c417")
DUMMY_FILE_GUID = uuid.UUID("d28b4d11-0ec5-5bda-8c6b-7805014c0e10")
DRIVER_FILE_GUID = uuid.uuid5(uuid.NAMESPACE_URL, "https://notawhoree.example/s23u/toolsfv/unlock-helper-driver")
LINUXLOADER_GUID = uuid.UUID("f536d559-459f-48fa-8bbc-43b554ecae8d")
HDRLEN = 0x48
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2}]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_input(env_name: str, pattern: str):
    if os.environ.get(env_name):
        p = Path(os.environ[env_name]).expanduser()
        if not p.is_file():
            raise SystemExit(f"{env_name}={p} not found")
        return p
    matches = sorted(INPUTS.glob(pattern))
    return matches[0] if matches else None


def lz4_decompress(data: bytes) -> bytes:
    if shutil.which("lz4"):
        r = subprocess.run(["lz4", "-d", "-c"], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if r.returncode == 0:
            return r.stdout
        raise SystemExit("lz4 failed: " + r.stderr.decode("utf-8", "replace"))
    try:
        import lz4.frame  # type: ignore
    except Exception as e:
        raise SystemExit("need lz4 CLI or python lz4 package (pip install lz4): " + str(e))
    return lz4.frame.decompress(data)


def extract_from_bl(path: Path, member: str) -> bytes:
    with tarfile.open(path, "r:*") as tf:
        if member not in tf.getnames():
            raise SystemExit(f"{path.name}: no {member}")
        raw = tf.extractfile(member).read()
    return lz4_decompress(raw)


def fv_header(length: int, block_size: int, ext_offset: int = 0) -> bytes:
    assert length % block_size == 0
    h = bytearray(HDRLEN)
    h[0x10:0x20] = FS_GUID.bytes_le
    struct.pack_into("<Q", h, 0x20, length)
    h[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", h, 0x2C, 0x0003FEFF)
    struct.pack_into("<H", h, 0x30, HDRLEN)
    struct.pack_into("<H", h, 0x32, 0)
    struct.pack_into("<H", h, 0x34, ext_offset)
    h[0x37] = 2
    struct.pack_into("<II", h, 0x38, length // block_size, block_size)
    struct.pack_into("<II", h, 0x40, 0, 0)
    words = struct.unpack_from("<36H", h, 0)
    struct.pack_into("<H", h, 0x32, (-sum(words)) & 0xFFFF)
    assert sum(struct.unpack_from("<36H", h, 0)) & 0xFFFF == 0
    return bytes(h)


def ffs_header(g: uuid.UUID, ftype: int, body_len: int) -> bytes:
    total = 24 + body_len
    h = bytearray(24)
    h[0:16] = g.bytes_le
    h[16] = 0
    h[17] = 0xAA
    h[18] = ftype
    h[19] = 0
    h[20:23] = total.to_bytes(3, "little")
    h[23] = 0xF8
    h[16] = (-(sum(h[0:16]) + sum(h[18:23]))) & 0xFF
    assert (sum(h) - h[17] - h[23]) & 0xFF == 0
    return bytes(h)


def section(stype: int, payload: bytes) -> bytes:
    total = 4 + len(payload)
    out = bytearray(total)
    out[0:3] = total.to_bytes(3, "little")
    out[3] = stype
    out[4:] = payload
    while len(out) % 4:
        out.append(0)
    return bytes(out)


def lzma_compress_stream(stream: bytes) -> bytes:
    comp = bytearray(lzma.compress(stream, format=lzma.FORMAT_ALONE, filters=LZMA_FILTERS))
    struct.pack_into("<Q", comp, 5, len(stream))
    return bytes(comp)


def lzma_decompress_stream(comp: bytes) -> bytes:
    return lzma.decompress(comp, format=lzma.FORMAT_ALONE)


def make_guid_section(fv: bytes) -> bytes:
    stream = b"\x04\x00\x00\x19" + (len(fv) + 4).to_bytes(3, "little") + b"\x17" + fv
    comp = lzma_compress_stream(stream)
    hdr = bytearray(24)
    hdr[0:3] = (24 + len(comp)).to_bytes(3, "little")
    hdr[3] = 0x02
    hdr[4:20] = LZMA_GUID.bytes_le
    struct.pack_into("<H", hdr, 20, 0x18)
    struct.pack_into("<H", hdr, 22, 1)
    return bytes(hdr) + comp


def parse_inner_fv(outer_ffs_section: bytes) -> bytes:
    doff = struct.unpack_from("<H", outer_ffs_section, 20)[0]
    stream = lzma_decompress_stream(outer_ffs_section[doff:])
    assert stream[7] == 0x17
    fv = stream[8:]
    assert fv[0x28:0x2C] == b"_FVH"
    return fv


def make_dyi3_outer(abl: bytes) -> bytes:
    assert len(abl) == 0x400000 and abl[:4] == b"\x7fELF"
    vol = abl[0x1000:0x1000 + 0x252000]
    assert vol[0x28:0x2C] == b"_FVH"
    assert sum(struct.unpack_from("<36H", vol, 0)) & 0xFFFF == 0
    size = int.from_bytes(vol[HDRLEN + 20:HDRLEN + 23], "little")
    end = HDRLEN + size
    new_len = (end + 0xFFF) & ~0xFFF
    out = bytearray(vol[:end] + b"\xff" * (new_len - end))
    struct.pack_into("<Q", out, 0x20, new_len)
    struct.pack_into("<I", out, 0x38, new_len // 0x200)
    out[HDRLEN:HDRLEN + 16] = REAL_FILE_GUID.bytes_le
    hdr = bytearray(out[HDRLEN:HDRLEN + 24])
    hdr[16] = hdr[17] = hdr[23] = 0
    out[HDRLEN + 16] = (-sum(hdr)) & 0xFF
    struct.pack_into("<H", out, 0x32, 0)
    struct.pack_into("<H", out, 0x32, (-sum(struct.unpack_from("<36H", out, 0))) & 0xFFFF)
    return bytes(out)


def make_dyi3_inner_full(real_outer: bytes) -> bytes:
    real_size = int.from_bytes(real_outer[0x48 + 20:0x48 + 23], "little")
    real_file = real_outer[0x48:0x48 + real_size]
    sec = real_file[24:]
    stream = lzma_decompress_stream(sec[struct.unpack_from("<H", sec, 20)[0]:])
    old_fv = stream[8:]
    assert old_fv[0x28:0x2C] == b"_FVH" and len(old_fv) == 0x3b61c0
    new_len = (len(old_fv) + 0xFFF) & ~0xFFF
    new_fv = bytearray(old_fv + b"\xff" * (new_len - len(old_fv)))
    struct.pack_into("<Q", new_fv, 0x20, new_len)
    struct.pack_into("<II", new_fv, 0x38, new_len // 0x1000, 0x1000)
    struct.pack_into("<II", new_fv, 0x40, 0, 0)
    struct.pack_into("<H", new_fv, 0x32, 0)
    struct.pack_into("<H", new_fv, 0x32, (-sum(struct.unpack_from("<36H", new_fv, 0))) & 0xFFFF)
    assert new_len == 0x3b7000
    return bytes(new_fv)


def parse_fv_files(fv: bytes):
    pos = HDRLEN
    res = []
    while pos + 24 <= len(fv):
        g = uuid.UUID(bytes_le=fv[pos:pos + 16])
        typ = fv[pos + 18]
        sz = int.from_bytes(fv[pos + 20:pos + 23], "little")
        if sz < 24 or pos + sz > len(fv):
            break
        res.append((g, typ, sz, pos))
        pos = (pos + sz + 7) & ~7
    return res


def make_dyi3_inner_min(real_outer: bytes) -> bytes:
    real_size = int.from_bytes(real_outer[0x48 + 20:0x48 + 23], "little")
    real_file = real_outer[0x48:0x48 + real_size]
    sec = real_file[24:]
    stream = lzma_decompress_stream(sec[struct.unpack_from("<H", sec, 20)[0]:])
    old_fv = stream[8:]
    files = parse_fv_files(old_fv)
    ll = [x for x in files if x[0] == LINUXLOADER_GUID]
    assert len(ll) == 1
    _, _, llsize, llpos = ll[0]
    llrec = old_fv[llpos:llpos + llsize]
    assert (sum(llrec[:24]) - llrec[17] - llrec[23]) & 0xFF == 0
    new_len = 0x1e0000
    nfv = bytearray(b"\xff" * new_len)
    nfv[:HDRLEN] = fv_header(new_len, 0x1000, 0x60)
    pad_end = (0x48 + 0x2C + 7) & ~7
    assert old_fv[0x60:0x70] == BOOTVOL_GUID.bytes_le
    nfv[0x48:pad_end] = old_fv[0x48:pad_end]
    nfv[0x78:0x78 + llsize] = llrec
    assert uuid.UUID(bytes_le=bytes(nfv[0x60:0x70])) == BOOTVOL_GUID
    assert uuid.UUID(bytes_le=bytes(nfv[0x78:0x88])) == LINUXLOADER_GUID
    return bytes(nfv)


def make_pad_area() -> bytes:
    h = bytearray(24)
    h[0:16] = b"\xff" * 16
    h[16] = 0
    h[17] = 0xAA
    h[18] = 0xF0
    h[19] = 0
    h[20:23] = (0x2C).to_bytes(3, "little")
    h[23] = 0xF8
    h[16] = (-(sum(h[0:16]) + sum(h[18:23]))) & 0xFF
    pad = bytes(h) + TOOLS_FV_GUID.bytes_le + struct.pack("<I", 0x14) + b"\xff" * 4
    assert len(pad) == 0x30
    return pad


def make_final_toolsfv(dyi3_inner: bytes, driver_pe: bytes) -> bytes:
    fv_len = 0x10000 + len(dyi3_inner)
    fv = bytearray(b"\xff" * fv_len)
    fv[:HDRLEN] = fv_header(fv_len, 0x1000, 0x60)
    fv[0x48:0x78] = make_pad_area()
    depex = section(0x13, b"\x06\x08")
    pe_sec = section(0x10, driver_pe)
    driver_ffs = ffs_header(DRIVER_FILE_GUID, 0x07, len(depex) + len(pe_sec)) + depex + pe_sec
    driver_end = 0x78 + len(driver_ffs)
    assert driver_end <= 0x10000
    fv[0x78:driver_end] = driver_ffs
    fv[0x10000:0x10000 + len(dyi3_inner)] = dyi3_inner
    assert uuid.UUID(bytes_le=bytes(fv[0x60:0x70])) == TOOLS_FV_GUID
    outer_sec = make_guid_section(bytes(fv))
    outer_file = ffs_header(DUMMY_FILE_GUID, 0x0B, len(outer_sec)) + outer_sec
    flen = (HDRLEN + len(outer_file) + 0xFFF) & ~0xFFF
    out = bytearray(b"\xff" * flen)
    out[:HDRLEN] = fv_header(flen, 0x200, 0)
    out[0x48:0x48 + len(outer_file)] = outer_file
    return bytes(out)


def compile_driver(src: Path, out_pe: Path, clang: str, lld: str):
    obj = out_pe.with_suffix(".obj")
    subprocess.run([clang, "--target=aarch64-pc-win32-coff", "-ffreestanding",
                    "-fno-stack-protector", "-fno-builtin", "-fshort-wchar", "-O2",
                    "-c", str(src), "-o", str(obj)], check=True)
    subprocess.run([lld, "/subsystem:efi_boot_service_driver", "/entry:DriverEntry",
                    "/machine:arm64", "/nodefaultlib", "/base:0",
                    "/timestamp:0x6b350614", "/out:" + str(out_pe), str(obj)], check=True)


# ------------------------- varstore patcher -------------------------
OLD_APP = "QuestUSB\0".encode("utf-16le")
NEW_APP = "LinuxLoader\0".encode("utf-16le")
APP_NAME = "DefaultBDSBootApp\0".encode("utf-16le")
VAR2_BASES = [0x2000, 0x19000, 0x67000, 0x6E000, 0x7A000]
ACTIVE_BASES = (0x2000, 0x19000)
SAMSUNG_GUID = uuid.UUID("882f8c2b-9646-435f-8de5-f208ff80c1bd").bytes_le
EFI_GLOBAL_GUID = uuid.UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c").bytes_le
LOADAUTO_NAME = "LoadAutoImageInPILFlag\0".encode("utf-16le")
LOADAUTO_DATA = struct.pack("<I", 1)


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def put32(b, off, v):
    struct.pack_into("<I", b, off, v & 0xFFFFFFFF)


def align4(x):
    return (x + 3) & ~3


def parse_store(d, base):
    if d[base:base + 4] != b"VAR2":
        raise ValueError(f"no VAR2 at {base:#x}")
    used, total = u32(d, base + 8), u32(d, base + 12)
    if used < 0x14 or total < used or base + total > len(d):
        raise ValueError(f"bad VAR2 at {base:#x}")
    parents = []
    po, end = base + 0x14, base + used
    while po < end:
        psz = u32(d, po)
        if psz < 0x14 or po + psz > end:
            raise ValueError(f"bad parent at {po:#x}")
        subs = []
        so, pend = po + 0x14, po + psz
        while so < pend:
            ss = u32(d, so)
            if ss < 0x18 or so + ss > pend:
                raise ValueError(f"bad subrecord at {so:#x}")
            dsz = u32(d, so + 12)
            nsz = struct.unpack_from("<H", d, so + 16)[0]
            name = bytes(d[so + 18:so + 18 + nsz])
            subs.append({"off": so, "size": ss, "name": name, "data_size": dsz, "name_size": nsz})
            so += ss
        if so != pend:
            raise ValueError(f"subrecords do not fill parent at {po:#x}")
        parents.append({"off": po, "size": psz, "guid": bytes(d[po + 4:po + 20]), "subs": subs})
        po += psz
    if po != end:
        raise ValueError(f"parents do not fill VAR2 at {base:#x}")
    return {"base": base, "used": used, "total": total, "parents": parents}


def find_app(d, st):
    hits = []
    for p in st["parents"]:
        for s in p["subs"]:
            if s["name"] != APP_NAME:
                continue
            rec = bytes(d[s["off"]:s["off"] + s["size"]])
            pos = rec.find(OLD_APP, 18 + s["name_size"])
            if pos < 0:
                raise SystemExit(f"no QuestUSB in DefaultBDSBootApp at {s['off']:#x}")
            if s["data_size"] != len(OLD_APP):
                raise SystemExit(f"unexpected DefaultBDSBootApp size at {s['off']:#x}")
            hits.append({"rec_off": s["off"], "size": s["size"], "data_off_rel": pos})
    if len(hits) != 1:
        raise SystemExit(f"expected one DefaultBDSBootApp in {st['base']:#x}, got {len(hits)}")
    return hits[0]


def patch_store(d, base):
    st = parse_store(d, base)
    if st["used"] <= 0x14:
        # Empty VAR2 copy (only the header). Older stores such as 0x7a000 can be
        # empty on some stock F5 dumps/CSCs; leave them untouched and skip.
        return None

    hits = []
    for p in st["parents"]:
        for sub in p["subs"]:
            if sub["name"] == APP_NAME:
                hits.append((p, sub))
    if len(hits) > 1:
        raise SystemExit(f"multiple DefaultBDSBootApp records in {base:#x}: {len(hits)}")

    old_used = st["used"]
    old_end = base + old_used
    old_crc = zlib.crc32(bytes(d[base:old_end])) & 0xFFFFFFFF

    if len(hits) == 1:
        # Existing copy: QuestUSB -> LinuxLoader, same behavior as before.
        p, sub = hits[0]
        rec_off, size = sub["off"], sub["size"]
        rec = bytes(d[rec_off:rec_off + size])
        data_rel = rec.find(OLD_APP, 18 + sub["name_size"])
        if data_rel < 0:
            if rec.find(NEW_APP, 18 + sub["name_size"]) >= 0:
                return old_crc, old_crc, base, old_used
            raise SystemExit(f"no QuestUSB in DefaultBDSBootApp at {rec_off:#x}")
        if sub["data_size"] != len(OLD_APP):
            raise SystemExit(f"unexpected DefaultBDSBootApp size at {rec_off:#x}")
        new_record_size = align4(data_rel + len(NEW_APP))
        if data_rel + len(NEW_APP) <= size:
            out = bytearray(d[rec_off:rec_off + size])
            put32(out, 12, len(NEW_APP))
            out[data_rel:data_rel + len(NEW_APP)] = NEW_APP
            d[rec_off:rec_off + size] = out
            delta = 0
        else:
            delta = new_record_size - size
            if old_end + delta > base + st["total"]:
                raise SystemExit(f"new VAR2 does not fit at {base:#x}")
            out = bytearray(new_record_size)
            keep = min(data_rel, size)
            out[:keep] = d[rec_off:rec_off + keep]
            put32(out, 0, new_record_size)
            put32(out, 12, len(NEW_APP))
            out[data_rel:data_rel + len(NEW_APP)] = NEW_APP
            after = bytes(d[rec_off + size:old_end])
            d[rec_off:rec_off + new_record_size] = out
            d[rec_off + new_record_size:rec_off + new_record_size + len(after)] = after
            put32(d, base + 8, old_used + delta)
            put32(d, p["off"], p["size"] + delta)
        new_used = old_used + delta
    else:
        # Missing copy: create DefaultBDSBootApp=LinuxLoader. Active stores use
        # the Samsung GUID parent; older NV copies use the EFI_GLOBAL parent.
        want_guid = SAMSUNG_GUID if base in ACTIVE_BASES else EFI_GLOBAL_GUID
        parent = next((p for p in st["parents"] if p["guid"] == want_guid), None)
        if parent is None and len(st["parents"]) == 1:
            parent = st["parents"][0]
        if parent is None:
            raise SystemExit(f"no suitable parent for DefaultBDSBootApp in {base:#x}")
        rec = make_subrecord(APP_NAME, NEW_APP)
        if old_end + len(rec) > base + st["total"]:
            raise SystemExit(f"no space for DefaultBDSBootApp in {base:#x}")
        print(f"WARNING: DefaultBDSBootApp is missing in VAR2 {base:#x}; "
              f"inserting DefaultBDSBootApp=LinuxLoader under GUID "
              f"{uuid.UUID(bytes_le=want_guid)}")
        insert_at = parent["off"] + parent["size"]
        after = bytes(d[insert_at:old_end])
        d[insert_at:insert_at + len(rec)] = rec
        d[insert_at + len(rec):insert_at + len(rec) + len(after)] = after
        put32(d, base + 8, old_used + len(rec))
        put32(d, parent["off"], parent["size"] + len(rec))
        new_used = old_used + len(rec)

    # Verify structure and the record content after patch/insert.
    st2 = parse_store(d, base)
    targets = [s for p in st2["parents"] for s in p["subs"] if s["name"] == APP_NAME]
    if len(targets) != 1:
        raise SystemExit(f"expected one DefaultBDSBootApp in {base:#x} after patch, got {len(targets)}")
    s2 = targets[0]
    rec2 = bytes(d[s2["off"]:s2["off"] + s2["size"]])
    if s2["data_size"] != len(NEW_APP) or rec2.find(NEW_APP, 18 + s2["name_size"]) < 0:
        raise SystemExit(f"DefaultBDSBootApp data mismatch at {base:#x} after patch")
    new_crc = zlib.crc32(bytes(d[base:base + new_used])) & 0xFFFFFFFF
    return old_crc, new_crc, base, new_used

def make_subrecord(name: bytes, data: bytes) -> bytes:
    name_size = len(name)
    data_off = align4(18 + name_size)
    size = align4(data_off + len(data))
    out = bytearray(size)
    put32(out, 0, size)
    put32(out, 4, 0)
    put32(out, 8, 0)
    put32(out, 12, len(data))
    struct.pack_into("<H", out, 16, name_size)
    out[18:18 + name_size] = name
    out[data_off:data_off + len(data)] = data
    return bytes(out)


def add_loadauto_active(d, base):
    st = parse_store(d, base)
    p = st["parents"][0]
    old_used = st["used"]
    old_crc = zlib.crc32(bytes(d[base:base + old_used])) & 0xFFFFFFFF
    rec = make_subrecord(LOADAUTO_NAME, LOADAUTO_DATA)
    end = base + old_used
    if end + len(rec) > base + st["total"]:
        raise SystemExit(f"no space for LoadAuto in {base:#x}")
    d[end:end + len(rec)] = rec
    put32(d, base + 8, old_used + len(rec))
    put32(d, p["off"], p["size"] + len(rec))
    new_used = old_used + len(rec)
    new_crc = zlib.crc32(bytes(d[base:base + new_used])) & 0xFFFFFFFF
    return old_crc, new_crc, base, new_used


def add_loadauto_efi_global(d, base):
    st = parse_store(d, base)
    old_used = st["used"]
    old_crc = zlib.crc32(bytes(d[base:base + old_used])) & 0xFFFFFFFF
    sub = make_subrecord(LOADAUTO_NAME, LOADAUTO_DATA)
    parent = struct.pack("<I", 0x14 + len(sub)) + EFI_GLOBAL_GUID + sub
    end = base + old_used
    if end + len(parent) > base + st["total"]:
        raise SystemExit(f"no space for EFI_GLOBAL in {base:#x}")
    d[end:end + len(parent)] = parent
    new_used = old_used + len(parent)
    put32(d, base + 8, new_used)
    new_crc = zlib.crc32(bytes(d[base:base + new_used])) & 0xFFFFFFFF
    return new_crc, new_used


def update_dstr_crcs(d, mapping):
    updated = 0
    pos = 0
    while True:
        pos = d.find(b"DStr", pos)
        if pos < 0:
            break
        if pos + 0x2C <= len(d):
            old = u32(d, pos + 0x14)
            if old in mapping:
                put32(d, pos + 0x14, mapping[old])
                put32(d, pos + 0x28, zlib.crc32(bytes(d[pos:pos + 0x28])) & 0xFFFFFFFF)
                updated += 1
        pos += 1
    if not updated:
        raise SystemExit("no DStr records updated")
    return updated


def missing_bds_bases(orig: bytes):
    missing = []
    for base in VAR2_BASES:
        if orig[base:base + 4] != b"VAR2":
            continue
        st = parse_store(orig, base)
        if st["used"] <= 0x14:
            continue
        if not any(s["name"] == APP_NAME for p in st["parents"] for s in p["subs"]):
            missing.append(base)
    return missing


def build_varstore(orig: bytes) -> bytes:
    if len(orig) != 0x80000:
        raise SystemExit(f"uefivarstore must be 512 KiB, got {len(orig)}")
    d = bytearray(orig)
    mapping = {}
    ranges = []
    seen = set()
    for base in VAR2_BASES:
        if orig[base:base + 4] != b"VAR2":
            continue
        res = patch_store(d, base)
        if res is None:
            if base in ACTIVE_BASES:
                raise SystemExit(f"active VAR2 store at {base:#x} is empty")
            seen.add(base)
            continue
        old_crc, _mid_crc, b, mid_used = res
        if base in ACTIVE_BASES:
            _m2, _m3, b, mid_used = add_loadauto_active(d, base)
            _m4, mid_used = add_loadauto_efi_global(d, base)
            old_orig_crc = zlib.crc32(orig[base:base + int.from_bytes(orig[base + 8:base + 12], "little")]) & 0xFFFFFFFF
            final_crc = zlib.crc32(bytes(d[base:base + mid_used])) & 0xFFFFFFFF
            mapping[old_orig_crc] = final_crc
        else:
            mapping[old_crc] = _mid_crc
        ranges.append((b, b + mid_used))
        seen.add(base)
    if len(seen) != len(VAR2_BASES):
        raise SystemExit("missing VAR2 stores")
    update_dstr_crcs(d, mapping)
    for off in range(0, len(d) - 0x30, 0x1000):
        if d[off:off + 4] == b"DStr":
            if (zlib.crc32(bytes(d[off:off + 0x28])) & 0xFFFFFFFF) != u32(d, off + 0x28):
                raise SystemExit(f"bad DStr CRC at {off:#x}")
    allowed = list(ranges)
    for off in range(0, len(d) - 0x30, 0x1000):
        if orig[off:off + 4] == b"DStr":
            allowed.append((off + 0x14, off + 0x2C))
    for i, (a, b) in enumerate(zip(orig, d)):
        if a != b and not any(lo <= i < hi for lo, hi in allowed):
            raise SystemExit(f"unexpected varstore change at {i:#x}")
    return bytes(d)


def main():
    cxga_tar = find_input("CXGA_BL_TAR", "BL_S918BXXS6CXGA_*.tar.md5")
    dyi3_tar = find_input("DYI3_BL_TAR", "BL_S918BXXS8DYI3_*.tar.md5")
    if not cxga_tar or not dyi3_tar:
        raise SystemExit("put official BL_S918BXXS6CXGA_*.tar.md5 and "
                         "BL_S918BXXS8DYI3_*.tar.md5 into inputs/ "
                         "(or set CXGA_BL_TAR/DYI3_BL_TAR)")
    varstore_path = find_input("UEFIVARSTORE", "uefivarstore.img")
    if not varstore_path and (ROOT / "uefivarstore_now.img").is_file():
        varstore_path = ROOT / "uefivarstore_now.img"
    if not varstore_path:
        raise SystemExit("put stock uefivarstore.img (512 KiB) into inputs/")

    print("BL CXGA:", cxga_tar)
    cxga_elf = extract_from_bl(cxga_tar, "uefi.elf.lz4")
    if sha(cxga_elf) != CXGA_UEFI_SHA:
        raise SystemExit("CXGA uefi.elf hash mismatch")
    print("BL DYI3:", dyi3_tar)
    abl = extract_from_bl(dyi3_tar, "abl.elf.lz4")
    if sha(abl) != DYI3_ABL_SHA:
        raise SystemExit("DYI3 abl.elf hash mismatch")

    clang = os.environ.get("CLANG") or shutil.which("clang")
    lld = os.environ.get("LLD_LINK") or shutil.which("lld-link") or ("/opt/homebrew/bin/lld-link" if Path("/opt/homebrew/bin/lld-link").is_file() else None)
    if not clang or not lld:
        raise SystemExit("need LLVM clang and lld-link, not clang-cl (or set CLANG/LLD_LINK)")

    OUT.mkdir(parents=True, exist_ok=True)
    img5 = cxga_elf + b"\xaf" * (0x500000 - len(cxga_elf))
    if sha(img5) != CXGA_5M_SHA:
        raise SystemExit("built uefi_cxga_5m.img hash mismatch")
    (OUT / "uefi_cxga_5m.img").write_bytes(img5)

    with tempfile.TemporaryDirectory(prefix="unlockbuild.") as td:
        td = Path(td)
        min_pe = td / "unlock_helper.efi"
        full_pe = td / "unlock_helper_full.efi"
        compile_driver(ROOT / "src" / "unlock_helper.c", min_pe, clang, lld)
        compile_driver(ROOT / "src" / "unlock_helper_full.c", full_pe, clang, lld)

        real_outer = make_dyi3_outer(abl)
        inner_full = make_dyi3_inner_full(real_outer)
        inner_min = make_dyi3_inner_min(real_outer)
        tools_min = make_final_toolsfv(inner_min, min_pe.read_bytes())
        tools_full = make_final_toolsfv(inner_full, full_pe.read_bytes())

    (OUT / "toolsfv_unlock.bin").write_bytes(tools_min)
    (OUT / "toolsfv_unlock_full.bin").write_bytes(tools_full)

    var_orig = varstore_path.read_bytes()
    if len(var_orig) != 0x80000:
        raise SystemExit(f"uefivarstore.img must be 512 KiB, got {len(var_orig)}")
    var_sha = sha(var_orig)
    if var_sha != STOCK_VARSTORE_SHA:
        print()
        print("WARNING: uefivarstore.img SHA-256 mismatch")
        print(f"  got:       {var_sha}")
        print(f"  reference: {STOCK_VARSTORE_SHA}")
        print("This can be normal for another CSC/region or device state, but check that it is")
        print("a stock dump from your own SM-S918B F5 phone before continuing.")
        try:
            input("Press Enter to continue, or Ctrl+C to abort...")
        except EOFError:
            raise SystemExit("aborted: uefivarstore.img sha256 mismatch")
        print()
    missing = missing_bds_bases(var_orig)
    if missing:
        print("WARNING: DefaultBDSBootApp is missing in your uefivarstore:")
        for base in missing:
            guid = "Samsung 882f8c2b-..." if base in ACTIVE_BASES else "EFI_GLOBAL 8be4df61-..."
            print(f"  VAR2 {base:#x} -> insert DefaultBDSBootApp=LinuxLoader under {guid}")
        print("build.py will create the missing variable in these stores. This changes the stock")
        print("varstore more than the reference build; check that the dump is from your stock F5 phone.")
        try:
            input("Press Enter to insert and continue, or Ctrl+C to abort...")
        except EOFError:
            raise SystemExit("aborted: missing DefaultBDSBootApp")
        print()
    var_out = build_varstore(var_orig)
    (OUT / "uefivarstore_linuxloader.img").write_bytes(var_out)

    names = [
        "uefi_cxga_5m.img",
        "toolsfv_unlock.bin",
        "toolsfv_unlock_full.bin",
        "uefivarstore_linuxloader.img",
    ]
    (OUT / "SHA256SUMS").write_text("".join(
        f"{sha((OUT / name).read_bytes())}  {name}\n" for name in names
    ))
    print()
    bad_hash = False
    for name, want in [
        ("uefi_cxga_5m.img", CXGA_5M_SHA),
        ("toolsfv_unlock.bin", TOOLS_MIN_SHA),
        ("toolsfv_unlock_full.bin", TOOLS_FULL_SHA),
        ("uefivarstore_linuxloader.img", VARSTORE_SHA),
    ]:
        got = sha((OUT / name).read_bytes())
        status = "OK" if got == want else "WARN"
        if got != want:
            bad_hash = True
        print(f"{status} {name}  {len((OUT / name).read_bytes())}  {got}")
    if bad_hash:
        print("\nWARNING: output hashes differ from the reference build. "
              "unlock.py accepts local output hashes from out/SHA256SUMS.")
    print("\nDone. Files are in out/")


if __name__ == "__main__":
    main()
