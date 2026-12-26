#!/usr/bin/env python3
"""MOMIX-CAB V07: offline-only builder for one verified backup + stream V02.
No USB, SCSI, serial, flash, or device access. Standard library only.
Output is a candidate dump, NOT a vendor upgrade package or proven raw flash image.
"""
import argparse
import binascii
import hashlib
import json
import struct
import sys
from pathlib import Path

SIZE = 0x80000
BASE = 0xE00
HEADER = 0x506F2
PAYLOAD = 0x50712
LENGTH = 9002
END = PAYLOAD + LENGTH
ORIGINAL_SHA = "e840ac707696cf6e9b1630580b32e57c6f067d4c4b7c41693c1b3c07687fa34e"
STREAM_SHA = "90d2fa26a95ca0370992042308cb9d4f2d140f81fe49ee6b4aefaf479f3ae05f"
V02_SHA = "bd09fa853ddd8d936d9fb2610a11606f3c6edf16cedcf131ee98d4935750cf78"
APP_SHA = "62f948a3d427106ffe795468932be42ef874fee1da7818716d70c1d2790ab71c"
CFG_SHA = "fb583805eadc438f87dd0eb38ba48871e3c17365703814db538bc58b01500029"
APP_HEAD = bytes.fromhex("d8 39 1b ae 00 01 e0 07 08 e8 04 00 83 02 00 00 61 70 70 5f 61 72 65 61 5f 68 65 61 64 00 ff ff")
STREAM_DIFF = {0xB70: (0x4C, 0x14), 0xB71: (0x0D, 0x0E), 0x190C: (0, 0xB4), 0x190D: (0, 0xC2)}
FLASH_DIFF = {0x506F2: (0xA1, 0x02), 0x506F3: (0x36, 0x0A), 0x506F4: (0x11, 0x4A), 0x506F5: (0xF6, 0x49),
              0x51282: (0x05, 0x5D), 0x51283: (0x9F, 0x9C), 0x5201E: (0x6C, 0xD8), 0x5201F: (0xF9, 0x3B)}
OUTPUT = "momix_custom_nomonitor_v01.bin"
REPORT = "momix_fw_builder_v07_report.json"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def crc(b):
    return binascii.crc_hqx(b, 0)

def mask(k, count=32):
    out = bytearray()
    for _ in range(count):
        out.append(k & 0xff)
        k = ((k << 1) ^ (0x1021 if k & 0x8000 else 0)) & 0xffff
    return out

def derive(original):
    m = bytes(x ^ y for x, y in zip(original[BASE:BASE+32], APP_HEAD))
    matches = [k for k in range(m[0], 65536, 256) if mask(k) == m]
    require(len(matches) == 1, "ENC calibration is not unique")
    return matches[0]

def transform(data, address, seed):
    require(address >= BASE and address + len(data) <= END, "ENC range outside validated application/resources")
    result = bytearray(data)
    for block in range(address & ~31, address + len(data), 32):
        m = mask(seed ^ (((block - BASE) >> 2) & 0xffff))
        for i in range(max(address, block), min(address + len(data), block + 32)):
            result[i-address] ^= m[i-block]
    return bytes(result)

def decoded(image, address, length, seed):
    return transform(image[address:address+length], address, seed)

def differences(a, b):
    require(len(a) == len(b), "unequal sizes")
    return {i: (x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y}

def header_fields(h, name):
    require(len(h) == 32, "header length")
    hc, dc, offset, size, attr, reserved, index, label = struct.unpack("<HHIIBBH16s", h)
    require(label.split(b"\0")[0] == name.encode(), "wrong entry: " + name)
    require(crc(h[2:]) == hc, "header CRC mismatch: " + name)
    return hc, dc, offset, size, attr, reserved, index

def check_resource(image, seed, addr, name, n):
    h = decoded(image, addr, 32, seed)
    f = header_fields(h, name)
    require(f[2] == 32 and f[3] == n+32, "resource layout mismatch: " + name)
    d = decoded(image, addr+32, n, seed)
    require(crc(d) == f[1], "resource data CRC mismatch: " + name)
    return h, d

def validate_app(image, seed):
    h = decoded(image, BASE, 32, seed)
    require(h == APP_HEAD, "app area header mismatch")
    f = header_fields(h, "app_area_head")
    require(crc(decoded(image, BASE+32, f[3]-32, seed)) == f[1], "app area CRC mismatch")
    ah = decoded(image, BASE+32, 32, seed)
    af = header_fields(ah, "app.bin")
    require((af[2], af[3]) == (0x100, 321288), "app layout mismatch")
    app = decoded(image, BASE+af[2], af[3], seed)
    require(crc(app) == af[1] and sha(app) == APP_SHA, "app integrity mismatch")
    tone = check_resource(image, seed, 0x4F608, "tone_zh", 0xE20)
    cfg = check_resource(image, seed, 0x50448, "cfg_tool.bin", 650)
    require(sha(cfg[1]) == CFG_SHA, "cfg_tool integrity mismatch")
    return tone, cfg

def check_stream(original, modified):
    require(sha(original) == STREAM_SHA and crc(original) == 0xED0C, "original stream mismatch")
    require(len(modified) == LENGTH and sha(modified) == V02_SHA and crc(modified) == 0x5257, "V02 stream mismatch")
    require(differences(original, modified) == STREAM_DIFF, "unexpected stream differences")
    def payload(b, r):
        ptr, n = struct.unpack_from("<IH", b, r+10)
        off = 0xAF6 + ptr
        require(off+n <= len(b), "stream record out of range")
        return b[off:off+n]
    records = list(range(0xB06, 0x15C7, 32))
    targets = [r for r in records if original[r+1:r+4] == b"\x7b\x73\x35"]
    require(len(records) == 87 and len(targets) == 5, "stream record count mismatch")
    for r in records:
        if r in targets:
            require(struct.unpack_from("<f", payload(modified, r))[0] == -90, "target gain mismatch")
            require(payload(modified, r)[4:] == payload(original, targets[1])[4:], "unexpected target EQ curve")
        else:
            require(payload(original, r) == payload(modified, r), "non-target payload changed")
    require(struct.unpack_from("<f", payload(modified, 0xC06))[0] == 4, "capture gain mismatch")
    require(struct.unpack_from("<f", payload(modified, 0xC26))[0] == 0, "LE audio gain mismatch")

def build(original, modified):
    require(len(original) == SIZE and sha(original) == ORIGINAL_SHA, "backup does not match this exact MOMIX unit")
    seed = derive(original)
    resources = validate_app(original, seed)
    oldh, oldstream = check_resource(original, seed, HEADER, "stream.bin", LENGTH)
    require(struct.unpack_from("<HH", oldh) == (0xA8EE, 0xED0C), "original checksum mismatch")
    check_stream(oldstream, modified)
    require(transform(oldh+oldstream, HEADER, seed) == original[HEADER:END], "original round-trip mismatch")
    newh = bytearray(oldh)
    struct.pack_into("<H", newh, 2, crc(modified))
    struct.pack_into("<H", newh, 0, crc(newh[2:]))
    require(struct.unpack_from("<HH", newh) == (0x944D, 0x5257), "new checksum mismatch")
    candidate = bytearray(original)
    candidate[HEADER:END] = transform(newh+modified, HEADER, seed)
    candidate = bytes(candidate)
    require(differences(original, candidate) == FLASH_DIFF, "unexpected firmware differences")
    h2, d2 = check_resource(candidate, seed, HEADER, "stream.bin", LENGTH)
    require(h2 == newh and d2 == modified, "candidate decode mismatch")
    require(validate_app(candidate, seed) == resources, "unrelated resources changed")
    restored = bytearray(candidate)
    restored[HEADER:END] = transform(oldh+oldstream, HEADER, seed)
    require(bytes(restored) == original, "offline inverse failed")
    report = {
        "status": "PASS_OFFLINE_ONLY",
        "format": "BR29 FD05 dump candidate; raw physical layout/restorability not proven",
        "original_sha256": sha(original), "stream_original_sha256": sha(oldstream),
        "stream_v02_sha256": sha(modified), "candidate_sha256": sha(candidate),
        "size_bytes": len(candidate), "changed_bytes": len(FLASH_DIFF),
        "header_crc16": {"original": "A8EE", "candidate": "944D"},
        "stream_crc16": {"original": "ED0C", "candidate": "5257"},
        "changes": [{"offset": f"0x{i:06X}", "original": f"{x:02X}", "candidate": f"{y:02X}"} for i,(x,y) in FLASH_DIFF.items()],
        "affected_4k_regions_assuming_raw_mapping": sorted({f"0x{i & ~4095:06X}" for i in FLASH_DIFF}),
        "checks": ["exact input hashes", "JLFS structure and CRC", "ENC original round-trip", "5 target gains -90 dB", "82 non-target record payloads unchanged", "USB capture +4 dB", "LE EQ 0 dB", "app and parent CRC preserved", "cfg and tone resource CRC preserved", "exact 8-byte diff", "full inverse byte equality"],
        "limitations": ["Preset 1 shares EQ curve of presets 2-5 in V02", "attenuation is not a routing disconnect", "active monitor pipeline and analog bypass not confirmed", "not an official upgrade package", "hardware recovery and flash write/erase protocol unverified", "no hardware test or commands"]
    }
    return candidate, report

def read_local(path, expected_size):
    p = Path(path)
    require(p.is_file(), "input must be a regular local file: " + str(p))
    require(p.stat().st_size == expected_size, "wrong file size: " + str(p))
    return p.read_bytes()

def selftest():
    require(crc(b"123456789") == 0x31C3, "CRC known vector")
    require(mask(0xffff, 8) == bytes.fromhex("ff df 9f 1f 1f 3e 7c f8"), "ENC vector")
    sample = bytes(range(99))
    require(transform(transform(sample, BASE+5, 0x1234), BASE+5, 0x1234) == sample, "ENC involution")
    require(transform(sample, BASE+5, 0x1234)[10:45] == transform(sample[10:45], BASE+15, 0x1234), "unaligned ENC")
    for bad in (b"", b"\0"*SIZE):
        try:
            build(bad, b"")
        except ValueError:
            pass
        else:
            raise ValueError("bad backup accepted")
    print("SELFTEST PASS: CRC, ENC, unaligned ranges, wrong backup rejection")
    print("No physical USB test performed.")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("selftest")
    for name in ("build", "verify"):
        a = sub.add_parser(name)
        a.add_argument("--original", required=True)
        a.add_argument("--stream", required=True)
        if name == "build":
            a.add_argument("--out-dir", required=True, help="new, non-existing local directory")
        else:
            a.add_argument("--candidate", required=True)
    args = p.parse_args()
    try:
        if args.command == "selftest":
            selftest()
            return 0
        original = read_local(args.original, SIZE)
        modified = read_local(args.stream, LENGTH)
        candidate, report = build(original, modified)
        if args.command == "verify":
            require(read_local(args.candidate, SIZE) == candidate, "candidate mismatch")
            print("VERIFY PASS: candidate matches deterministic build")
        else:
            out = Path(args.out_dir)
            require(not out.exists(), "output directory already exists; use a new directory")
            out.mkdir(parents=False, exist_ok=False)
            with (out / OUTPUT).open("xb") as f:
                f.write(candidate)
            require((out / OUTPUT).read_bytes() == candidate, "output readback mismatch")
            with (out / REPORT).open("x", encoding="utf-8") as f:
                json.dump(report, f, indent=2)
                f.write("\n")
            print("BUILD PASS: " + str(out / OUTPUT))
            print("REPORT: " + str(out / REPORT))
        print("SIZE:", SIZE)
        print("CHANGED_BYTES:", report["changed_bytes"])
        print("CANDIDATE_SHA256:", report["candidate_sha256"])
        print("OFFLINE_ONLY: no hardware access; NOT FLASH-READY")
        return 0
    except (OSError, ValueError, struct.error) as e:
        print("STOP:", e, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
