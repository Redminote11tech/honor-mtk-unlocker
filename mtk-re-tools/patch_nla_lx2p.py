#!/usr/bin/env python3
"""Patch Honor X5c Plus (NLA-LX2P, MagicOS 9) LK and rebuild cert2 hashes.

Port of the Rust logic in core/src/lk.rs and core/src/cert.rs:

1. Find the single ``SIG_10_JDY`` signature in the LK payload:
   ``ff f7 ae ff 05 46 40 b3 00 26 c4 f8 04 51``.
2. Replace the 4 bytes at signature+4:
   ``05 46 40 b3`` -> ``01 25 00 bf`` (sb/stub the unlock check).
3. For every partition whose cert2 hashes no longer match, prepend the
   CERT2 hash-override block ``[0]`` (0xA0) with the new OIDs and hashes
   before the original cert2, then rebuild the container.

The override is NOT a real signature. It only works if the preloader on
the device accepts hash override (old seclib parser). If it does not, the
phone can fail to boot. Keep a verified recovery path.

Usage:
    python patch_nla_lx2p.py lk_a.bin
    python patch_nla_lx2p.py lk_a.bin lk_patched.bin
"""

import hashlib
import struct
import sys

MTK_BLOB_MAGIC = 0x58881688
MTK_HEADER2_MAGIC = 0x58891689
PAYLOAD_OFFSET = 0x200

SIG_10_JDY = bytes([
    0xFF, 0xF7, 0xAE, 0xFF, 0x05, 0x46, 0x40, 0xB3,
    0x00, 0x26, 0xC4, 0xF8, 0x04, 0x51,
])
PATCH_BEFORE = bytes([0x05, 0x46, 0x40, 0xB3])
PATCH_AFTER = bytes([0x01, 0x25, 0x00, 0xBF])
SIG_SITE_REL = 4

# cert.rs constants
CERT_MAGIC = 0x58881688
CERT_EXT_MAGIC = 0x58891689
HEADER_SIZE = 512
IMAGE_HASH_ALIGNMENT = 16


def u32_le(b, o):
    return struct.unpack_from("<I", b, o)[0]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------
# LK container (port of core/src/cert.rs)
# --------------------------------------------------------------------------

class Header:
    def __init__(self, raw):
        if len(raw) < HEADER_SIZE:
            raise ValueError("header too short")
        raw = bytes(raw[:HEADER_SIZE])
        magic = u32_le(raw, 0)
        if magic != CERT_MAGIC:
            raise ValueError("invalid magic 0x%08x" % magic)
        ext_magic = u32_le(raw, 0x30)
        dsize = u32_le(raw, 4)
        dsize_extend = u32_le(raw, 0x48)
        if ext_magic == CERT_EXT_MAGIC:
            data_size = (dsize_extend << 32) | dsize
        else:
            data_size = dsize
        if data_size > 0x10000000:
            raise ValueError("data_size implausible: 0x%x" % data_size)
        name_raw = raw[8:40]
        end = name_raw.find(0)
        if end < 0:
            end = 32
        self.raw = bytearray(raw)
        self.magic = magic
        self.dsize = dsize
        self.name = name_raw[:end].decode("utf-8", "replace")
        self.ext_magic = ext_magic
        self.hdr_size = u32_le(raw, 0x34)
        self.image_list_end = u32_le(raw, 0x40)
        self.alignment = u32_le(raw, 0x44)
        self.dsize_extend = dsize_extend

    def is_extended(self):
        return self.ext_magic == CERT_EXT_MAGIC

    def size(self):
        return self.hdr_size if self.is_extended() else HEADER_SIZE

    def data_size(self):
        if self.is_extended():
            return (self.dsize_extend << 32) | self.dsize
        return self.dsize

    def alignment_value(self):
        # cert.rs Header::alignment(): 8 for non-extended headers
        return self.alignment if self.is_extended() else 8

    def set_image_list_end(self, val):
        self.image_list_end = val
        if self.is_extended():
            self.raw[0x40:0x44] = struct.pack("<I", val)

    def set_data_size(self, val):
        self.dsize = val
        self.dsize_extend = 0
        self.raw[4:8] = struct.pack("<I", val)

    def to_bytes(self):
        return bytes(self.raw)


class Partition:
    def __init__(self, header, data, end_offset):
        self.header = header
        self.data = bytearray(data)
        self.certs = []
        self.end_offset = end_offset

    @classmethod
    def from_bytes(cls, contents, offset):
        start = 0x4040 if contents[:4] == b"BFBF" else 0
        if len(contents) < start + HEADER_SIZE:
            raise ValueError("header out of bounds")
        header = Header(contents[start:start + HEADER_SIZE])
        header_size = header.size()
        data_size = header.data_size()
        end = offset + start + header_size + data_size
        alignment = header.alignment_value()
        if alignment > 0 and end % alignment != 0:
            end += alignment - (end % alignment)
        data_start = start + header_size
        if data_start + data_size > len(contents):
            raise ValueError("partition data out of bounds")
        data = contents[data_start:data_start + data_size]
        return cls(header, data, end)

    def cert2(self):
        return self.certs[1] if len(self.certs) > 1 else None

    def compute_hashes(self):
        header_hash = hashlib.sha256(self.header.to_bytes()).digest()
        data = bytes(self.data)
        pad = (IMAGE_HASH_ALIGNMENT - (len(data) % IMAGE_HASH_ALIGNMENT)) % IMAGE_HASH_ALIGNMENT
        data += b"\x00" * pad
        image_hash = hashlib.sha256(data).digest()
        return header_hash, image_hash

    def to_bytes(self):
        out = bytearray(self.header.to_bytes())
        out += self.data
        alignment = self.header.alignment_value()
        if alignment > 0 and len(self.data) % alignment != 0:
            out += b"\x00" * (alignment - (len(self.data) % alignment))
        for cert in self.certs:
            out += cert.to_bytes()
        return bytes(out)


class Image:
    def __init__(self):
        self.partitions = []

    @classmethod
    def parse(cls, contents):
        image = cls()
        offset = 0
        while offset < len(contents):
            try:
                part = Partition.from_bytes(contents[offset:], offset)
            except ValueError:
                break
            if part.header.magic != CERT_MAGIC:
                break
            is_ext = part.header.is_extended()
            list_end = part.header.image_list_end
            if part.header.name.startswith("cert"):
                if not image.partitions:
                    raise ValueError("cert before partition")
                image.partitions[-1].certs.append(part)
            else:
                image.partitions.append(part)
            if is_ext and list_end == 1:
                break
            offset = part.end_offset
        return image

    def rebuild(self):
        if not self.partitions:
            return b""
        out = bytearray()
        for p in self.partitions:
            p.header.set_image_list_end(0)
            for c in p.certs:
                c.header.set_image_list_end(0)
        last = self.partitions[-1]
        if last.certs:
            last.certs[-1].header.set_image_list_end(1)
        else:
            last.header.set_image_list_end(1)
        for p in self.partitions:
            out += p.to_bytes()
        return bytes(out)


# --------------------------------------------------------------------------
# DER helpers and CERT2 override (port of core/src/cert.rs)
# --------------------------------------------------------------------------

def der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    return bytes([0x80 | len(body)]) + body


def der_bitstring(data):
    return b"\x03" + der_len(len(data) + 1) + b"\x00" + data


def der_contents(raw):
    if not raw:
        return None
    p = 1
    if p >= len(raw):
        return None
    l0 = raw[p]
    p += 1
    if l0 < 0x80:
        length = l0
    else:
        n = l0 & 0x7F
        if n == 0 or p + n > len(raw):
            return None
        length = int.from_bytes(raw[p:p + n], "big")
        p += n
    if p + length > len(raw):
        return None
    return raw[p:p + length]


def child_tlv(raw, index):
    off = 0
    cur = 0
    while off < len(raw):
        p = off + 1
        if p >= len(raw):
            return None
        l0 = raw[p]
        p += 1
        if l0 < 0x80:
            length = l0
        else:
            n = l0 & 0x7F
            if n == 0 or p + n > len(raw):
                return None
            length = int.from_bytes(raw[p:p + n], "big")
            p += n
        if p + length > len(raw):
            return None
        if cur == index:
            return raw[off:p + length]
        cur += 1
        off = p + length
    return None


def override_hashes(cert2):
    """Return (header_hash, image_hash) stored in cert2, or None."""
    if cert2 and cert2[0] == 0xA0:
        content = der_contents(cert2)
        if content is None:
            return None
        hh_tlv = child_tlv(content, 1)
        ih_tlv = child_tlv(content, 3)
        if hh_tlv is None or ih_tlv is None or len(hh_tlv) < 35 or len(ih_tlv) < 35:
            return None
        return hh_tlv[3:35], ih_tlv[3:35]
    outer = der_contents(cert2)
    if outer is None:
        return None
    tbs_tlv = child_tlv(outer, 0)
    if tbs_tlv is None:
        return None
    tbs = der_contents(tbs_tlv)
    if tbs is None:
        return None
    header_tlv = child_tlv(tbs, 14)
    image_tlv = child_tlv(tbs, 10)
    if header_tlv is None or image_tlv is None or len(header_tlv) < 35 or len(image_tlv) < 35:
        return None
    return header_tlv[3:35], image_tlv[3:35]


def cert2_matches(cert2, header_hash, image_hash):
    got = override_hashes(cert2)
    return got is not None and got[0] == header_hash and got[1] == image_hash


def build_hash_override_block(cert2, header_hash, image_hash):
    outer = der_contents(cert2)
    if outer is None:
        raise ValueError("cert2 is not a DER SEQUENCE")
    tbs_tlv = child_tlv(outer, 0)
    if tbs_tlv is None:
        raise ValueError("TBS missing")
    tbs = der_contents(tbs_tlv)
    if tbs is None:
        raise ValueError("TBS contents missing")
    header_oid = child_tlv(tbs, 13)
    image_oid = child_tlv(tbs, 9)
    if header_oid is None or image_oid is None:
        raise ValueError("OID missing in cert2")
    content = header_oid + der_bitstring(header_hash) + image_oid + der_bitstring(image_hash)
    return b"\xA0" + der_len(len(content)) + content


def cert2_override(cert2, header_hash, image_hash):
    return build_hash_override_block(cert2, header_hash, image_hash) + bytes(cert2)


def set_cert2_data(partition, data):
    partition.data = bytearray(data)
    partition.header.set_data_size(len(data))


# --------------------------------------------------------------------------
# Patching
# --------------------------------------------------------------------------

def check_lk_header(data):
    if len(data) < PAYLOAD_OFFSET + 64:
        raise ValueError("image too small for an LK container (%d bytes)" % len(data))
    if u32_le(data, 0) != MTK_BLOB_MAGIC:
        raise ValueError("not an MTK blob: magic 0x%08x" % u32_le(data, 0))
    blob_len = u32_le(data, 4)
    if blob_len == 0 or blob_len > len(data) + 0x10:
        raise ValueError("suspicious blob length 0x%x" % blob_len)
    ident = data[8:16].split(b"\x00", 1)[0].decode("ascii", "replace")
    if ident.lower() != "lk":
        raise ValueError("blob id is %r, not 'lk'" % ident)
    if u32_le(data, 0x30) != MTK_HEADER2_MAGIC:
        raise ValueError("header2 marker missing at 0x30")


def find_patch_site(data):
    matches = []
    i = PAYLOAD_OFFSET
    end = len(data) - len(SIG_10_JDY)
    while i <= end:
        if data[i:i + len(SIG_10_JDY)] == SIG_10_JDY:
            matches.append(i + SIG_SITE_REL)
        i += 1
    if not matches:
        raise ValueError("SIG_10_JDY not found in image: not an NLA-LX2P LK")
    if len(matches) > 1:
        raise ValueError(
            "SIG_10_JDY found %d times (at %s), refusing to guess"
            % (len(matches), ", ".join("0x%x" % m for m in matches))
        )
    site = matches[0]
    cur = bytes(data[site:site + 4])
    if cur == PATCH_AFTER:
        raise ValueError("image already patched at 0x%x" % site)
    if cur != PATCH_BEFORE:
        raise ValueError(
            "bytes at 0x%x are %s, expected %s"
            % (site, cur.hex(" "), PATCH_BEFORE.hex(" "))
        )
    return site


def patch_image(data):
    check_lk_header(data)
    site = find_patch_site(data)

    out = bytearray(data)
    out[site:site + 4] = PATCH_AFTER

    image = Image.parse(bytes(out))
    signed = []

    for part in image.partitions:
        cert2 = part.cert2()
        if cert2 is None:
            continue
        header_hash, image_hash = part.compute_hashes()
        if cert2_matches(bytes(cert2.data), header_hash, image_hash):
            continue
        ov = cert2_override(bytes(cert2.data), header_hash, image_hash)
        set_cert2_data(cert2, ov)
        signed.append(part.header.name)

    if signed:
        result = image.rebuild()
    else:
        result = bytes(out)

    # Self-check: parse the result back and confirm the patch and cert2.
    check_image = Image.parse(result)
    patched_ok = False
    for part in check_image.partitions:
        cert2 = part.cert2()
        if cert2 is None:
            continue
        header_hash, image_hash = part.compute_hashes()
        if cert2_matches(bytes(cert2.data), header_hash, image_hash):
            patched_ok = True
        else:
            raise ValueError("cert2 hash mismatch in rebuilt image for %r" % part.header.name)

    if site + 4 > len(result) or bytes(result[site:site + 4]) != PATCH_AFTER:
        raise ValueError("patch verification failed")

    return {
        "site": site,
        "signed": signed,
        "cert2_ok": patched_ok,
        "result": result,
    }


def main(argv):
    if len(argv) < 2 or len(argv) > 3:
        print(__doc__)
        return 2

    src = argv[1]
    dst = argv[2] if len(argv) == 3 else src + ".patched.bin"

    with open(src, "rb") as f:
        data = f.read()

    print("input : %s (%d bytes, sha256 %s)" % (src, len(data), sha256(data)))

    try:
        info = patch_image(data)
    except ValueError as e:
        print("error : %s" % e)
        return 1

    result = info["result"]
    with open(dst, "wb") as f:
        f.write(result)

    print("site  : 0x%x  %s -> %s" % (info["site"], PATCH_BEFORE.hex(" "), PATCH_AFTER.hex(" ")))
    if info["signed"]:
        print("cert2 : hash-override rebuilt for %s" % ", ".join(info["signed"]))
    else:
        print("cert2 : already matched, no change")
    print("output: %s (%d bytes, sha256 %s)" % (dst, len(result), sha256(result)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
