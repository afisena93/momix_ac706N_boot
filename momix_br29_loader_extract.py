#!/usr/bin/env python3
"""Offline BR29 SDK JLFV inspection/extraction; Python 3 standard library only.
This tool never accesses USB, RAM or flash. It extracts the data section
unchanged, NOT decrypted. A CRC-valid section is not proof it is executable
or compatible with the target ROM. Do not upload it before transport review.
"""
import argparse
import binascii
import hashlib
from pathlib import Path
import struct

def crc(data):
    return binascii.crc_hqx(data, 0)

def enc_block(data):
    key = 0xffff
    out = bytearray()
    for byte in data:
        out.append(byte ^ (key & 255))
        key = ((key << 1) ^ (0x1021 if key & 0x8000 else 0)) & 0xffff
    return bytes(out)

def inspect(raw):
    def require(ok, message):
        if not ok:
            raise ValueError(message)
    require(len(raw) >= 96, "truncated container")
    h = enc_block(raw[:32])
    require(h[:4] == b"JLFV", "invalid JLFV magic")
    header_crc, dir_crc, size, count, fmt = struct.unpack_from("<HHIII",h,4)
    require(size == len(raw), "declared length mismatch")
    require(count == 2 and fmt == 3, "unsupported layout")
    require(crc(h[6:]) == header_crc, "header CRC mismatch")
    require(crc(raw[32:96]) == dir_crc, "directory CRC mismatch")
    sections = {}
    ranges = []
    for index in range(count):
        start = 32 + 32 * index
        row = enc_block(raw[start:start+32])
        number, attr, check, offset, length, flags = struct.unpack_from("<BBHIII",row)
        name = row[16:].split(b"\x00",1)[0].decode("ascii")
        require(number == index and name in ("version","data") and
                name not in sections, "unexpected directory record")
        require(offset >= 96 and length > 0 and offset+length <= len(raw),
                "section bounds invalid")
        require(all(offset+length <= a or offset >= b for a,b in ranges),
                "overlapping sections")
        ranges.append((offset,offset+length))
        body = raw[offset:offset+length]
        require(crc(body) == check, f"{name} CRC mismatch")
        sections[name] = (offset,length,check,flags,attr,body)
        print(f"{name}: offset=0x{offset:X}, len={length} (0x{length:X}), "
              f"CRC16=0x{check:04X} PASS, flags=0x{flags:X}, attr=0x{attr:X}")
    require(set(sections) == {"version","data"}, "missing sections")
    print(f"Header CRC16=0x{header_crc:04X} PASS; directory CRC16=0x{dir_crc:04X} PASS")
    payload = sections["data"][-1]
    print("Source SHA256 :",hashlib.sha256(raw).hexdigest())
    print("Payload SHA256:",hashlib.sha256(payload).hexdigest())
    return payload

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("--output",type=Path,help="optional new output file (no overwrite)")
    a=p.parse_args()
    try:
        raw=a.input.read_bytes()
        payload=inspect(raw)
        if a.output:
            with a.output.open("xb") as f:
                f.write(payload)
            print("Extracted unchanged:",a.output)
        print("OFFLINE ONLY: no USB, RAM or flash operation performed.")
    except (OSError,ValueError,UnicodeError,struct.error) as exc:
        p.exit(1,f"STOP: {exc}\n")
if __name__=="__main__":
    main()
