#!/usr/bin/env python3
"""BR29 RAM stage test v0.3 — Windows x64, Python standard library.

Only INQUIRY, fixed FD07 RAM reads and one FB06 transfer of the verified
first 512 encrypted bytes of the SDK BR29 loader to 0x102000.
No jump, flash read/write/erase, key access or driver changes.
FB06 is experimental on BR29; the SDK address is a candidate RAM region.
Do not use with any other target. Unplug to discard staged RAM.
"""
import argparse
import binascii
import ctypes as C
import hashlib
import os
from pathlib import Path
import re
import struct
import sys

BASE = 0x102000
MAGIC = "孟黎我爱你，玉林".encode("gb2312")
INQUIRY = bytes.fromhex("12 00 00 00 24 00")
IDENT = ("BR29", "UBOOT1.00", "1.00")

def mengli(data):
    crc = binascii.crc_hqx(b"\xff\xff", 0xffff)
    out = bytearray(len(data))
    for i, value in enumerate(data):
        crc = binascii.crc_hqx(MAGIC[i%len(MAGIC):i%len(MAGIC)+1],crc)
        out[i] = value ^ (crc & 255)
    return bytes(out)

def cdb_read(a,n):
    if (a,n) not in ((BASE,512),(BASE+256,256)):
        raise ValueError("RAM read outside fixed test allowlist")
    return (b"\xfd\x07"+struct.pack(">IH",a,n)).ljust(16,b"\xff")

ALLOWED = {INQUIRY:36, cdb_read(BASE,512):512, cdb_read(BASE+256,256):256}
CONTAINER_SHA = "48a7a43e46a4b9b74f28083fc9efd2e118d5f91e68023a08a58c76de8c512f8a"
PAYLOAD_SHA = "0c3ae354b9d31901c7ad91f65ac1b459e8fd0c9366bbe80f4ff36819d7533ad5"
BLOCK_SHA = "6c8999451efcaee79f407a4fce5c7560cc854cdd3fa018e08976b492ff9c6d7f"
WRITE_CDB = bytes.fromhex("fb0600102000020000fd03ffffffffff")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def loader_block(path):
    blob = Path(path).read_bytes()
    if len(blob) == 24256 and sha(blob) == CONTAINER_SHA:
        blob = blob[192:]
    if len(blob) != 24064 or sha(blob) != PAYLOAD_SHA:
        raise ValueError("Loader payload size/SHA256 does not match verified BR29 SDK file")
    first = blob[:512]
    if sha(first) != BLOCK_SHA or write_cdb(first) != WRITE_CDB:
        raise ValueError("First-block verification failed")
    return first

def write_cdb(block):
    if len(block) != 512 or sha(block) != BLOCK_SHA:
        raise ValueError("Only the exact verified SDK block is allowed")
    return (b"\xfb\x06"+struct.pack(">IH",BASE,len(block))+b"\x00"+
            struct.pack("<H",binascii.crc_hqx(block,0))).ljust(16,b"\xff")


class SPTD(C.Structure):
    _fields_ = [
        ("Length",C.c_uint16),("ScsiStatus",C.c_uint8),
        ("PathId",C.c_uint8),("TargetId",C.c_uint8),("Lun",C.c_uint8),
        ("CdbLength",C.c_uint8),("SenseInfoLength",C.c_uint8),
        ("DataIn",C.c_uint8),("DataTransferLength",C.c_uint32),
        ("TimeOutValue",C.c_uint32),("DataBuffer",C.c_void_p),
        ("SenseInfoOffset",C.c_uint32),("Cdb",C.c_uint8*16)]

class Packet(C.Structure):
    _fields_=[("sptd",SPTD),("sense",C.c_uint8*32)]

class WindowsSCSI:
    def __init__(self,path):
        if os.name != "nt" or C.sizeof(C.c_void_p)!=8:
            raise RuntimeError("Windows 11 x64 and 64-bit Python required")
        if not re.fullmatch(r"\\\\\.\\(?:HardDiskVolume|PhysicalDrive)[0-9]+",path,re.I):
            raise ValueError("Use the exact currently discovered volume/physical drive path")
        k=C.WinDLL("kernel32",use_last_error=True)
        self.open=k.CreateFileW
        self.open.argtypes=[C.c_wchar_p,C.c_uint32,C.c_uint32,C.c_void_p,
                            C.c_uint32,C.c_uint32,C.c_void_p]
        self.open.restype=C.c_void_p
        self.close=k.CloseHandle
        self.close.argtypes=[C.c_void_p]; self.close.restype=C.c_int
        self.io=k.DeviceIoControl
        self.io.argtypes=[C.c_void_p,C.c_uint32,C.c_void_p,C.c_uint32,
                          C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32),C.c_void_p]
        self.io.restype=C.c_int
        # SCSI_PASS_THROUGH_DIRECT requires read/write handle ACCESS on Windows.
        # This does not issue any write request; transfer() permits only data-in.
        self.h=self.open(path,0xc0000000,3,None,3,0,None)
        if self.h in (None,C.c_void_p(-1).value):
            raise C.WinError(C.get_last_error())
    def __enter__(self): return self
    def __exit__(self,*_): self.close(self.h)
    def transfer(self,cdb,n,out=None):
        if out is None:
            if ALLOWED.get(cdb)!=n:
                raise ValueError("CDB not on read allowlist")
        elif (n != 512 or not isinstance(out,bytes) or
              cdb != WRITE_CDB or write_cdb(out) != cdb):
            raise ValueError("RAM DATA_OUT rejected: not the exact SDK block")
        packet=Packet()
        # Page-aligned buffer to accommodate adapter alignment masks.
        storage=C.create_string_buffer(n+4095)
        offset=(-C.addressof(storage))%4096
        addr=C.addressof(storage)+offset
        if out is None: C.memset(addr,0xa5,n)
        else: C.memmove(addr,out,n)
        s=packet.sptd
        s.Length=C.sizeof(SPTD)
        s.TargetId=1
        s.CdbLength=len(cdb)
        s.SenseInfoLength=32
        s.DataIn=1 if out is None else 0 # DATA_IN / DATA_OUT
        s.DataTransferLength=n
        s.TimeOutValue=5
        s.DataBuffer=addr
        s.SenseInfoOffset=Packet.sense.offset
        s.Cdb[:len(cdb)]=cdb
        count=C.c_uint32()
        ok=self.io(self.h,0x4d014,C.byref(packet),C.sizeof(packet),
                   C.byref(packet),C.sizeof(packet),C.byref(count),None)
        if not ok: raise C.WinError(C.get_last_error())
        if count.value < C.sizeof(SPTD):
            raise RuntimeError(f"Short SCSI ioctl output ({count.value})")
        if s.ScsiStatus != 0:
            raise RuntimeError(f"SCSI status=0x{s.ScsiStatus:02X}, sense={bytes(packet.sense[:s.SenseInfoLength]).hex(' ')}")
        if s.DataTransferLength != n:
            raise RuntimeError(f"Short SCSI transfer: {s.DataTransferLength}/{n}")
        if out is not None: return None
        result=C.string_at(addr,n)
        if result==b"\xa5"*n:
            raise RuntimeError("Input buffer unchanged or ambiguous; refusing")
        return result

def identify(dev):
    b=dev.transfer(INQUIRY,36)
    if len(b)!=36: raise ValueError("Short INQUIRY")
    actual=tuple(b[start:end].decode("ascii").strip()
                 for start,end in ((8,16),(16,32),(32,36)))
    print("SCSI identity:", " / ".join(actual))
    if actual!=IDENT: raise ValueError("Not exact BR29 UBOOT1.00 1.00; STOP")
    return actual

def classify(whole,tail,repeat):
    if len(whole)!=512 or len(tail)!=256 or len(repeat)!=512:
        return "SHORT_READ"
    if whole!=repeat: return "UNSTABLE"
    raw=(whole[256:]==tail)
    # If ENC resets per request, decipher the first 512 then scramble its tail
    # as a separate 256-byte transfer.
    scr=(mengli(mengli(whole)[256:])==tail)
    if raw and not scr: return "RAW_CONSISTENT"
    if scr and not raw: return "MENGLI_PER_REQUEST_MATCH"
    return "INCONCLUSIVE"

def stage(dev, block):
    identify(dev)
    print("Fixed RAM-only range: 0x00102000..0x001021FF")
    print("Encrypted SDK block SHA256:",sha(block))
    print("Decoded block SHA256:      ",sha(mengli(block)))
    if input("Type CHECK to perform read-only preflight: ").strip()!="CHECK":
        print("Cancelled."); return 1
    a=dev.transfer(cdb_read(BASE,512),512)
    b=dev.transfer(cdb_read(BASE+256,256),256)
    c=dev.transfer(cdb_read(BASE,512),512)
    result=classify(a,b,c)
    print("ROM_PREFLIGHT:",result)
    if result!="MENGLI_PER_REQUEST_MATCH":
        raise RuntimeError("Preflight does not confirm expected cipher; no upload")
    if a==block:
        print("ALREADY_MATCHES: no write sent; cannot validate a new FB06 transfer")
        return 2
    print("The next operation WRITES ONE SDK block into candidate volatile RAM.")
    print("No execution, no flash op. Power-cycle to discard the staged block.")
    if input("Type STAGE512 to send one candidate FB06 RAM write: ").strip()!="STAGE512":
        print("Cancelled; no upload.");return 1
    dev.transfer(write_cdb(block),512,out=block)
    print("FB06_TRANSFER_OK (readback still required)")
    r=dev.transfer(cdb_read(BASE,512),512)
    t=dev.transfer(cdb_read(BASE+256,256),256)
    r2=dev.transfer(cdb_read(BASE,512),512)
    print("READBACK_SHA256:",sha(r))
    print("REPEAT_SHA256:  ",sha(r2))
    if r==block and r2==r and t==mengli(mengli(block)[256:]):
        print("STAGE512_RESULT: VERIFIED")
        print("Exactly one RAM block staged; NO JUMP or flash command sent.")
        return 0
    print("STAGE512_RESULT: MISMATCH_OR_UNSTABLE")
    print("STOP; no retry or jump. Unplug/replug and re-enter UBOOT.")
    return 2

def selftest():
    a=bytes(range(256))*2
    assert classify(a,a[256:],a)=="RAW_CONSISTENT"
    e=mengli(a)
    assert classify(e,mengli(a[256:]),e)=="MENGLI_PER_REQUEST_MATCH"
    assert classify(e,mengli(a[256:]),a)=="UNSTABLE"
    assert classify(a,bytes(255),a)=="SHORT_READ"
    assert classify(a,bytes(256),a)=="INCONCLUSIVE"
    assert cdb_read(BASE,512).hex()=="fd07001020000200ffffffffffffffff"
    assert cdb_read(BASE+256,256).hex()=="fd07001021000100ffffffffffffffff"
    try:cdb_read(BASE-1,512)
    except ValueError:pass
    else:raise AssertionError("range check failed")
    assert len(ALLOWED)==3
    assert WRITE_CDB.hex()=="fb0600102000020000fd03ffffffffff"
    assert len(WRITE_CDB)==16
    try: write_cdb(bytes(512))
    except ValueError: pass
    else: raise AssertionError("wrong block accepted")
    if C.sizeof(C.c_void_p)==8:
        assert C.sizeof(SPTD)==56 and Packet.sense.offset==56
    print("SELFTEST PASS: classification, exact CDBs, invalid block rejection, x64 ABI")
    print("No physical USB test performed.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["inquiry","stage512","selftest","inspect"])
    p.add_argument("--device")
    p.add_argument("--loader", help="SDK br29loader.bin or exact extracted payload")
    a=p.parse_args()
    try:
        if a.action=="selftest":selftest();return 0
        if a.action in ("stage512","inspect"):
            if not a.loader: raise ValueError("--loader required")
            block=loader_block(a.loader)
            print("SDK loader SHA256 verified; first-block CDB:",write_cdb(block).hex(" "))
            if a.action=="inspect":
                print("OFFLINE_INSPECT_OK: no USB access.");return 0
        if not a.device:raise ValueError("--device is required; obtain current path from jldevfind.py")
        with WindowsSCSI(a.device) as dev:
            if a.action=="inquiry":identify(dev);return 0
            return stage(dev,block)
    except (OSError,RuntimeError,ValueError,EOFError) as e:
        print("STOP:",e,file=sys.stderr);return 1
    except KeyboardInterrupt:
        print("Stopped.");return 130

if __name__=="__main__":sys.exit(main())

