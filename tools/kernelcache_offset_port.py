#!/usr/bin/env python3
"""Port Fluidity's exact-build kernel addresses to another 24B156 device.

The method does not need a symbol table.  For every known static address it
finds the ADRP-based code references in a reference kernelcache, turns the
instructions around those references into position-independent masked words
(immediates and branch targets dropped), and locates the same masked window in
the target kernelcache.  The ADRP+offset pair at the landed site then yields
the target-side address.

Requirements: python3, numpy, lzfse (pip install numpy lzfse).

Usage examples
--------------
Local kernelcaches:
    python3 tools/kernelcache_offset_port.py \
        --reference kc_iPhone18_1.bin --target kc_iPhone18_3.bin \
        --symbols allproc=0xfffffe000b7f4940 \
        --symbols platform_task_policy=0xfffffe0007eb1600

Straight from an IPSW (downloads only the kernelcache, range requests):
    python3 tools/kernelcache_offset_port.py --ipsw-url <URL> \
        --ipsw-entry kernelcache.release.v57 --target-out kc_target.bin \
        --reference kc_iPhone18_1.bin --symbols allproc=0xfffffe000b7f4940
"""
import argparse
import struct
import sys
import time
import urllib.request
import zlib

try:
    import numpy as np
except ImportError:  # pragma: no cover
    sys.exit("numpy is required: pip install numpy")
try:
    import lzfse
except ImportError:  # pragma: no cover
    sys.exit("lzfse is required: pip install lzfse")

# ---------------------------------------------------------------- IPSW access


class RemoteZip:
    """Ranged ZIP reader so a 13 GB IPSW only costs the kernelcache."""

    def __init__(self, url):
        self.url = url
        with urllib.request.urlopen(
                urllib.request.Request(url, method="HEAD"), timeout=60) as r:
            self.size = int(r.headers["content-length"])

    def get(self, start, end):
        for attempt in range(6):
            try:
                req = urllib.request.Request(
                    self.url, headers={"Range": f"bytes={start}-{end}"})
                with urllib.request.urlopen(req, timeout=180) as r:
                    data = r.read()
                if len(data) == end - start + 1:
                    return data
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"range {start}-{end}: {exc}\n")
            time.sleep(1 + attempt)
        raise RuntimeError(f"range fetch failed {start}-{end}")

    def entries(self):
        tail = self.get(max(0, self.size - 200000), self.size - 1)
        i = tail.rfind(b"PK\x05\x06")
        if i < 0:
            raise RuntimeError("no EOCD record")
        n_total, cd_size, cd_off = struct.unpack_from("<HII", tail, i + 10)
        j = tail.rfind(b"PK\x06\x06")
        if j >= 0:
            n_total, cd_size, cd_off = struct.unpack_from("<QQQQ", tail, j + 32)
        cd = self.get(cd_off, cd_off + cd_size - 1)
        out, p = [], 0
        while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02":
            (method, _, _, _, csize, usize, nlen, elen, clen, _, _, _,
             lho) = struct.unpack_from("<HHHHIIIHHHHHII", cd, p)
            name = cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")
            extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
            q = 0
            while q + 4 <= len(extra):
                tag, sz = struct.unpack_from("<HH", extra, q)
                if tag == 0x0001:
                    vals, k = extra[q + 4:q + 4 + sz], 0
                    for field in ("usize", "csize", "lho"):
                        cur = {"usize": usize, "csize": csize, "lho": lho}[field]
                        if cur == 0xFFFFFFFF:
                            (v,) = struct.unpack_from("<Q", vals, k)
                            k += 8
                            if field == "usize": usize = v
                            elif field == "csize": csize = v
                            else: lho = v
                q += 4 + sz
            out.append(dict(name=name, method=method, csize=csize, usize=usize,
                            lho=lho))
            p += 46 + nlen + elen + clen
        return out

    def read(self, e):
        head = self.get(e["lho"], e["lho"] + 29)
        nlen, elen = struct.unpack_from("<HH", head, 26)
        start = e["lho"] + 30 + nlen + elen
        raw = self.get(start, start + e["csize"] - 1)
        return raw if e["method"] == 0 else zlib.decompress(raw, -15)


def ipsw_kernelcache(url, entry, out_path=None):
    z = RemoteZip(url)
    match = [e for e in z.entries() if e["name"] == entry]
    if not match:
        raise SystemExit(f"{entry} not found in IPSW")
    blob = z.read(match[0])
    # IM4P wraps an LZFSE stream whose payload starts with the bvx2 block magic.
    at = blob.find(b"bvx2")
    if at < 0:
        raise SystemExit("unexpected kernelcache payload (no LZFSE block)")
    data = lzfse.decompress(blob[at:])
    if out_path:
        with open(out_path, "wb") as fh:
            fh.write(data)
    return data

# ------------------------------------------------------------- Mach-O parsing


def load_kc(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return parse_kc(data)


def parse_kc(data):
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise SystemExit("not a 64-bit Mach-O kernelcache")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    p, segs = 32, {}
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, p)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = data[p + 8:p + 24].split(b"\0")[0].decode()
            segs[name] = struct.unpack_from("<QQQQ", data, p + 24)
        p += size
    return data, segs

# ------------------------------------------------------------ ARM64 decoding


def sext(value, bits):
    m = 1 << (bits - 1)
    return (value ^ m) - m


def decode_adrp(w, pc):
    imm = (sext((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)) << 12
    return w & 31, (pc & ~0xFFF) + imm


def decode_add_imm(w):
    if (w & 0xFF800000) != 0x91000000:
        return None
    imm = (w >> 10) & 0xFFF
    if ((w >> 22) & 3) == 1:
        imm <<= 12
    return w & 31, (w >> 5) & 31, imm


def decode_mem_imm(w):
    if (w & 0xFFC00000) in (0xF9400000, 0xB9400000, 0xF9000000, 0xB9000000):
        scale = 8 if (w >> 30) & 1 else 4
        return w & 31, (w >> 5) & 31, ((w >> 10) & 0xFFF) * scale
    if (w & 0xFFC00000) in (0x39400000, 0x39000000, 0x79400000, 0x79000000):
        scale = 2 if (w >> 30) & 1 else 1
        return w & 31, (w >> 5) & 31, ((w >> 10) & 0xFFF) * scale
    if (w & 0xFFE00C00) in (0xF8400000, 0xB8400000, 0xF8000000, 0xB8000000):
        return w & 31, (w >> 5) & 31, sext((w >> 12) & 0x1FF, 9)
    return None


MASKS = [
    (0x9F000000, 0x90000000, 0xFF00001F),  # adrp
    (0x9F000000, 0x10000000, 0xFF00001F),  # adr
    (0xFF800000, 0x91000000, 0xFFC003FF),  # add imm
    (0xFFC00000, 0xF9400000, 0xFFC003FF),  # ldr 64 uoff
    (0xFFC00000, 0xB9400000, 0xFFC003FF),  # ldr 32 uoff
    (0xFFC00000, 0xF9000000, 0xFFC003FF),  # str 64 uoff
    (0xFFC00000, 0xB9000000, 0xFFC003FF),  # str 32 uoff
    (0xFFC00000, 0x39400000, 0xFFC003FF),  # ldrb
    (0xFFC00000, 0x39000000, 0xFFC003FF),  # strb
    (0xFFE00C00, 0xF8400000, 0xFFE00FFF),  # ldur
    (0xFFE00C00, 0xF8000000, 0xFFE00FFF),  # stur
    (0xFC000000, 0x94000000, 0xFC000000),  # bl
    (0xFC000000, 0x14000000, 0xFC000000),  # b
    (0xFF000010, 0x54000000, 0xFF000010),  # b.cond
    (0x7E000000, 0x34000000, 0x7E000000),  # cbz / cbnz
    (0x7E000000, 0x36000000, 0x7E000000),  # tbz / tbnz
    (0x3B000000, 0x18000000, 0x3B00001F),  # ldr literal
    (0x3B000000, 0x58000000, 0x3B00001F),  # ldr literal 64
]


def mask_words(words):
    out = words.copy()
    for keep, val, mask in MASKS:
        sel = (words & keep) == val
        if sel.any():
            out[sel] = words[sel] & np.uint32(mask)
    return out


class Image:
    def __init__(self, path):
        self.data, self.segs = load_kc(path)
        self.words, self.masked = {}, {}
        for name, (_, _, off, size) in self.segs.items():
            arr = np.frombuffer(self.data, dtype="<u4", count=size // 4, offset=off)
            self.words[name] = arr
            self.masked[name] = mask_words(arr)

    def window(self, seg, index, length):
        return self.masked[seg][index:index + length]

    def find(self, needle, segs=("__TEXT_EXEC", "__PRELINK_TEXT")):
        hits = []
        for name in segs:
            m = self.masked.get(name)
            if m is None or len(m) < len(needle):
                continue
            for c in np.flatnonzero(m[:len(m) - len(needle) + 1] == needle[0]):
                if np.array_equal(m[c:c + len(needle)], needle):
                    hits.append((name, int(c)))
        return hits

# ------------------------------------------------------------- reference walk


def adrp_refs(img, seg, target, span=8):
    words = img.words[seg]
    pages, out = {}, []
    for i, w in enumerate(words.tolist()):
        if (w & 0x9F000000) == 0x90000000:
            rd, page = decode_adrp(w, img.segs[seg][0] + i * 4)
            pages[rd] = (page, i)
            continue
        decoded = decode_add_imm(w) or decode_mem_imm(w)
        if decoded:
            rd, rn, imm = decoded
            if rn in pages and i - pages[rn][1] <= span:
                if pages[rn][0] + imm == target:
                    out.append((img.segs[seg][0] + i * 4, i))
        rd = w & 31
        if rd in pages and rd:
            pages.pop(rd)
    return out


def feeding_adrp(img, seg, ref_index, target):
    words = img.words[seg]
    for k in range(ref_index - 1, max(ref_index - 9, -1), -1):
        w = int(words[k])
        if (w & 0x9F000000) != 0x90000000:
            continue
        rd, page = decode_adrp(w, img.segs[seg][0] + k * 4)
        decoded = decode_add_imm(int(words[ref_index])) or \
            decode_mem_imm(int(words[ref_index]))
        if decoded and decoded[1] == rd and page + decoded[2] == target:
            return k
    return None


def port_symbol(src, dst, target, width=20):
    votes = {}
    for seg in ("__TEXT_EXEC", "__PRELINK_TEXT"):
        if seg not in src.segs:
            continue
        for _, index in adrp_refs(src, seg, target):
            adrp_index = feeding_adrp(src, seg, index, target)
            if adrp_index is None:
                continue
            start = max(adrp_index - 2, 0)
            needle = src.window(seg, start, width)
            for name, at in dst.find(needle):
                ai = at + (adrp_index - start)
                w = int(dst.words[name][ai])
                rd, page = decode_adrp(w, dst.segs[name][0] + ai * 4)
                decoded = decode_add_imm(int(dst.words[name][ai + index - adrp_index]))
                if decoded is None:
                    decoded = decode_mem_imm(int(dst.words[name][ai + index - adrp_index]))
                if decoded is None:
                    continue
                value = page + decoded[2]
                votes[value] = votes.get(value, 0) + 1
    return sorted(votes.items(), key=lambda kv: -kv[1])


def segment_facts(img):
    base = img.segs["__PRELINK_TEXT"][0]
    linkedit = img.segs["__LINKEDIT"][0]
    data = img.segs["__DATA"]
    text_exec = img.segs["__TEXT_EXEC"]
    facts = {
        "staticKernelBase": base,
        "imageSize": linkedit - base,
        "scratchBase": data[0] + data[1] - 0x3000,
        "textExecBase": text_exec[0] + text_exec[1] - 0x90C000,
        "dataShift": 0,
    }
    return facts


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reference", required=True,
                    help="kernelcache of a device whose addresses are known")
    ap.add_argument("--target", help="target kernelcache file")
    ap.add_argument("--target-out", help="where to save a downloaded kernelcache")
    ap.add_argument("--ipsw-url", help="IPSW URL to pull the target kernelcache from")
    ap.add_argument("--ipsw-entry", default="kernelcache.release.v57",
                    help="zip entry inside the IPSW (default: kernelcache.release.v57)")
    ap.add_argument("--symbols", action="append", default=[],
                    metavar="NAME=0xADDR", help="reference-side address to port")
    ap.add_argument("--sweep", default="",
                    help="comma separated kernel VAs that must keep the same delta")
    ap.add_argument("--width", type=int, default=20, help="masked window length")
    args = ap.parse_args()

    if args.ipsw_url:
        sys.stderr.write("downloading kernelcache from IPSW...\n")
        ipsw_kernelcache(args.ipsw_url, args.ipsw_entry, args.target_out)
        args.target = args.target_out
    if not args.target:
        ap.error("either --target or --ipsw-url is required")

    src = Image(args.reference)
    dst = Image(args.target)
    facts = segment_facts(dst)
    print("target segment facts (from Mach-O headers):")
    for key in ("staticKernelBase", "imageSize", "scratchBase", "textExecBase"):
        print(f"  {key:<18} 0x{facts[key]:016x}")

    delta_votes = {}
    for item in filter(None, args.sweep.split(",")):
        target = int(item, 0)
        rows = port_symbol(src, dst, target, args.width)
        top = rows[:3]
        print(f"sweep 0x{target:016x} -> " + ", ".join(
            f"0x{v:016x} x{c}" for v, c in top))
        if top:
            delta_votes[top[0][0] - target] = delta_votes.get(top[0][0] - target, 0) + top[0][1]
    if delta_votes:
        delta = max(delta_votes.items(), key=lambda kv: kv[1])[0]
        print(f"uniform __DATA delta: {delta:#x}")

    for assignment in args.symbols:
        name, _, raw = assignment.partition("=")
        target = int(raw, 0)
        rows = port_symbol(src, dst, target, args.width)
        if not rows:
            print(f"{name:<28} no translatable reference")
            continue
        value, count = rows[0]
        print(f"{name:<28} 0x{value:016x}  (votes {count}, "
              f"alternates {len(rows) - 1})")


if __name__ == "__main__":
    main()
