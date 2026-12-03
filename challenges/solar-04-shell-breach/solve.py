#!/usr/bin/env python3
"""Solve solar-04-shell-breach from files/disk.vhd.

Pure Python stdlib only.  Pipeline:
  dynamic VHD -> raw NTFS -> MFT attributes/runlists -> ADS
  -> repeating-XOR key recovery (known plaintext flag prefix)
  -> validate and print the flag.

Nothing from the challenge directory is modified; all parsing is in memory.
"""

import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DISK = HERE / "files" / "disk.vhd"


# --------------------------------------------------------------------------
# little / big endian helpers
# --------------------------------------------------------------------------
def u8(buf, off):
    return buf[off]


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def be32(buf, off):
    return struct.unpack_from(">I", buf, off)[0]


def be64(buf, off):
    return struct.unpack_from(">Q", buf, off)[0]


# --------------------------------------------------------------------------
# 1. Dynamic VHD -> raw disk image
# --------------------------------------------------------------------------
def vhd_to_raw(data):
    """Expand a Microsoft dynamic VHD (or return a fixed VHD payload)."""
    # VHD footer: a copy at offset 0 for dynamic disks, canonical at end.
    if data[:8] == b"conectix":
        footer_off = 0
    elif data[-512:-504] == b"conectix":
        footer_off = len(data) - 512
    else:
        raise ValueError("not a VHD: no 'conectix' footer")

    disk_type = be32(data, footer_off + 60)   # 2 = fixed, 3 = dynamic
    orig_size = be64(data, footer_off + 48)
    if orig_size == 0 or orig_size > 1 << 34:
        orig_size = be64(data, 48)

    if disk_type == 2:                         # fixed disk: strip footer
        return bytearray(data[:orig_size])

    if disk_type != 3:
        raise ValueError("unsupported VHD disk type %d" % disk_type)

    # Dynamic header lives at sector 1.
    if data[512:520] != b"cxsparse":
        raise ValueError("missing cxsparse dynamic header")
    table = be64(data, 512 + 16)               # BAT byte offset
    n_blocks = be32(data, 512 + 28)            # max table entries
    block_size = be32(data, 512 + 32)
    if not (512 <= block_size <= 16 << 20):
        raise ValueError("bad VHD block size")
    if table + 4 * n_blocks > len(data):
        raise ValueError("BAT outside image")

    # Sector bitmap is padded to a 512-byte boundary.
    bitmap_size = ((block_size // 512 + 7) // 8 + 511) // 512 * 512
    raw = bytearray(orig_size)
    for i in range(n_blocks):
        sector = be32(data, table + 4 * i)
        if sector == 0xFFFFFFFF:
            continue                           # unallocated block
        start = sector * 512
        for s in range(block_size // 512):
            # bitmap tells which sectors in this block are present
            if data[start + s // 8] & (0x80 >> (s % 8)):
                dst = i * block_size + s * 512
                if dst >= len(raw):
                    break
                src = start + bitmap_size + s * 512
                raw[dst:dst + 512] = data[src:src + 512]
    return raw


# --------------------------------------------------------------------------
# 2. NTFS boot sector / partition location
# --------------------------------------------------------------------------
def find_ntfs_partition(raw):
    """Return byte offset of the NTFS partition."""
    if raw[3:11] == b"NTFS    ":
        return 0
    for i in range(4):                         # four MBR partition entries
        ent = 446 + 16 * i
        if ent + 16 > len(raw):
            break
        lba = u32(raw, ent + 8)
        if lba == 0:
            continue
        off = lba * 512
        if off + 512 <= len(raw) and raw[off + 3:off + 11] == b"NTFS    ":
            return off
    raise ValueError("no NTFS partition found")


# --------------------------------------------------------------------------
# 3. MFT / attribute / runlist parsing
# --------------------------------------------------------------------------
def apply_fixup(rec, sector_size):
    """Apply the NTFS update-sequence-array fixup to one MFT record."""
    usa = u16(rec, 4)
    count = u16(rec, 6)
    if count == 0 or usa + count * 2 > len(rec):
        return False
    for s in range(1, count):
        end = s * sector_size
        if end > len(rec):
            return False
        rec[end - 2:end] = rec[usa + 2 * s: usa + 2 * s + 2]
    return True


def parse_runlist(buf):
    """Yield (lcn, cluster_count, is_sparse) from an NTFS runlist."""
    pos = 0
    lcn = 0
    while pos < len(buf):
        header = buf[pos]
        if header == 0:
            break
        pos += 1
        len_sz = header & 0x0F
        off_sz = header >> 4
        if len_sz == 0 or pos + len_sz + off_sz > len(buf):
            break
        count = int.from_bytes(buf[pos:pos + len_sz], "little")
        pos += len_sz
        delta = int.from_bytes(buf[pos:pos + off_sz], "little", signed=True)
        pos += off_sz
        lcn += delta
        yield lcn, count, off_sz == 0


def attribute_value(attr, raw, part, cluster_size):
    """Extract an attribute's value, resolving non-resident runlists."""
    if attr[8] == 0:                            # resident
        val_len = u32(attr, 16)
        val_off = u16(attr, 20)
        return attr[val_off:val_off + val_len]

    # non-resident
    data_size = u64(attr, 48)
    run_off = u16(attr, 32)
    result = bytearray()
    for lcn, count, sparse in parse_runlist(attr[run_off:]):
        if sparse:
            result.extend(b"\x00" * (count * cluster_size))
        else:
            off = part + lcn * cluster_size
            result.extend(raw[off:off + count * cluster_size])
        if len(result) >= data_size:
            break
    return bytes(result[:data_size])


def iter_attributes(rec):
    """Yield attribute byte slices from a fixed-up MFT record."""
    pos = u16(rec, 20)
    while pos + 16 <= len(rec):
        typ = u32(rec, pos)
        if typ == 0xFFFFFFFF:                   # end marker
            break
        length = u32(rec, pos + 4)
        if length < 24 or pos + length > len(rec):
            break
        yield rec[pos:pos + length]
        pos += length


def attr_name(attr):
    n = attr[9]
    if n == 0:
        return ""
    off = u16(attr, 10)
    return attr[off:off + n * 2].decode("utf-16le", "replace")


def parse_streams(raw, part, cluster_size, record_size, mft_off):
    """Parse the whole $MFT and return a list of (index, path, name, data)."""
    # Read $MFT's own $DATA runlist from record 0.
    rec0 = bytearray(raw[mft_off:mft_off + record_size])
    if rec0[:4] != b"FILE":
        raise ValueError("MFT record 0 signature is not FILE")
    apply_fixup(rec0, 512)
    mft_attr = None
    for attr in iter_attributes(rec0):
        if u32(attr, 0) == 0x80:                # $DATA, unnamed
            mft_attr = attr
            break
    if mft_attr is None:
        raise ValueError("$MFT has no $DATA attribute")
    mft_bytes = attribute_value(mft_attr, raw, part, cluster_size)
    if len(mft_bytes) < record_size:
        raise ValueError("cannot read $MFT data")

    # First pass: record names and parent references, to build paths.
    records = {}
    n_records = len(mft_bytes) // record_size
    for idx in range(n_records):
        rec = bytearray(mft_bytes[idx * record_size:(idx + 1) * record_size])
        if rec[:4] != b"FILE":
            continue
        if not apply_fixup(rec, 512):
            continue
        flags = u16(rec, 22)
        if flags & 0x0002:                      # directory, no $DATA
            pass
        name = None
        parent = None
        data_streams = []
        for attr in iter_attributes(rec):
            typ = u32(attr, 0)
            if typ == 0x30:                     # $FILE_NAME
                val = attribute_value(attr, raw, part, cluster_size)
                if len(val) >= 66:
                    parent = u64(val, 0) & 0xFFFFFFFFFFFF
                    name_len = val[64]
                    name = val[66:66 + name_len * 2].decode("utf-16le", "replace")
            elif typ == 0x80:                   # $DATA (named => ADS)
                sname = attr_name(attr)
                sval = attribute_value(attr, raw, part, cluster_size)
                data_streams.append((sname, sval))
        records[idx] = {"parent": parent, "name": name, "streams": data_streams}

    # Resolve parent chain to a path.
    def path_of(idx):
        parts = []
        seen = set()
        cur = idx
        while cur in records and cur not in seen:
            seen.add(cur)
            info = records[cur]
            if info["name"] is None:
                break
            if info["name"] not in (".", ".."):
                parts.append(info["name"])
            cur = info["parent"]
        return "\\".join(reversed(parts))

    out = []
    for idx, info in records.items():
        path = path_of(idx)
        for sname, sval in info["streams"]:
            if sname:                           # only alternate data streams
                out.append((idx, path, sname, sval))
    return out


# --------------------------------------------------------------------------
# 4. Repeating-XOR key recovery + flag validation
# --------------------------------------------------------------------------
FLAG_RE = re.compile(rb"^SOLARCTF\{[\x20-\x7e]+\}$")
KNOWN_PREFIX = b"SOLARCTF{"


def decrypt_with_key(cipher, key):
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(cipher))


def recover_flag(cipher):
    """Try known-plaintext and candidate-key XOR recovery."""
    if not cipher:
        return None

    # (a) Known-plaintext attack: the flag format is public.  For every
    #     possible repeating-key length, derive the key from the prefix and
    #     accept only a fully printable, well-formed flag.
    for klen in range(1, len(KNOWN_PREFIX) + 1):
        key = bytearray(klen)
        consistent = True
        for i, pt in enumerate(KNOWN_PREFIX):
            p = i % klen
            kb = pt ^ cipher[i]
            if key[p] and key[p] != kb:
                consistent = False
                break
            key[p] = kb
        if not consistent:
            continue
        out = decrypt_with_key(cipher, bytes(key))
        if FLAG_RE.fullmatch(out):
            return out, bytes(key)

    # (b) Candidate keys from printable tokens present in the stream bytes
    #     (and their hex-decoded forms), for cases where the known prefix is
    #     not enough to pin the whole key.
    tokens = set()
    for m in re.finditer(rb"[\x20-\x7e]{3,64}", cipher):
        tok = m.group(0)
        tokens.add(tok)
        if len(tok) % 2 == 0 and re.fullmatch(rb"[0-9A-Fa-f]+", tok):
            try:
                tokens.add(bytes.fromhex(tok.decode()))
            except ValueError:
                pass
    for key in tokens:
        if not key:
            continue
        out = decrypt_with_key(cipher, key)
        if FLAG_RE.fullmatch(out):
            return out, key
    return None


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------
def main():
    if not DISK.is_file():
        print("error: missing %s" % DISK, file=sys.stderr)
        return 2

    vhd = DISK.read_bytes()
    raw = vhd_to_raw(vhd)

    part = find_ntfs_partition(raw)
    boot = raw[part:part + 512]
    sector_size = u16(boot, 11)
    sectors_per_cluster = boot[13]
    cluster_size = sector_size * sectors_per_cluster
    mft_lcn = u64(boot, 48)
    mft_off = part + mft_lcn * cluster_size
    rec_code = int.from_bytes(boot[64:65], "little", signed=True)
    record_size = (1 << -rec_code) if rec_code < 0 else rec_code * cluster_size
    if sector_size != 512 or record_size < 512:
        print("error: unsupported NTFS geometry", file=sys.stderr)
        return 3

    streams = parse_streams(raw, part, cluster_size, record_size, mft_off)

    # Prefer the suspicious report ADS, but try every named stream.
    ordered = sorted(streams, key=lambda s: (s[2] != "metadata", s[0]))
    for idx, path, sname, data in ordered:
        found = recover_flag(data)
        if found:
            flag, key = found
            print(flag.decode("ascii"))
            return 0

    print("error: no XOR-encoded flag found in named streams", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
