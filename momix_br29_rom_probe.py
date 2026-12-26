#!/usr/bin/env python3
"""BR29 ROM transport probe v0.2 — Windows x64, Python standard library.

Only SCSI INQUIRY and candidate ROM v2 READ_MEMORY (FD07) are available.
No RAM upload, jump, flash read/write/erase, key access or driver changes.
READ_MEMORY is not yet verified on physical BR29; old Jieli ROMs may
temporarily scramble the addressed RAM during reads. Address is fixed
to the start of SDK's BR29 -boot 0x102000 region, and only 512 bytes.
"""
import argparse
import binascii
import ctypes as C
import hashlib
import os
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
    def transfer(self,cdb,n):
        if ALLOWED.get(cdb)!=n:
            raise ValueError("CDB not on read-only allowlist")
        packet=Packet()
        # Page-aligned buffer to accommodate adapter alignment masks.
        storage=C.create_string_buffer(n+4095)
        offset=(-C.addressof(storage))%4096
        addr=C.addressof(storage)+offset
        C.memset(addr,0xa5,n)
        s=packet.sptd
        s.Length=C.sizeof(SPTD)
        s.TargetId=1
        s.CdbLength=len(cdb)
        s.SenseInfoLength=32
        s.DataIn=1 # SCSI_IOCTL_DATA_IN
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

def probe(dev):
    identify(dev)
    print("Fixed read range: 0x00102000..0x001021FF (512 bytes)")
    if input("Type RAM to confirm candidate BR29 RAM read: ").strip()!="RAM":
        print("Cancelled; no vendor command.");return 1
    a=dev.transfer(cdb_read(BASE,512),512)
    b=dev.transfer(cdb_read(BASE+256,256),256)
    c=dev.transfer(cdb_read(BASE,512),512)
    print("FULL 512 SHA256: ",hashlib.sha256(a).hexdigest())
    print("TAIL 256 SHA256: ",hashlib.sha256(b).hexdigest())
    print("REPEAT 512 SHA256:",hashlib.sha256(c).hexdigest())
    result=classify(a,b,c)
    print("ROM_PROBE_RESULT:",result)
    print("No RAM loader upload, no jump, no flash or key operations.")
    return 0 if result in ("RAW_CONSISTENT","MENGLI_PER_REQUEST_MATCH") else 2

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
    if C.sizeof(C.c_void_p)==8:
        assert C.sizeof(SPTD)==56 and Packet.sense.offset==56
    print("SELFTEST PASS: classification, exact CDBs, fixed allowlist, x64 ABI")
    print("No physical USB test performed.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["inquiry","probe","selftest"])
    p.add_argument("--device")
    a=p.parse_args()
    try:
        if a.action=="selftest":selftest();return 0
        if not a.device:raise ValueError("--device is required; obtain current path from jldevfind.py")
        with WindowsSCSI(a.device) as dev:
            if a.action=="inquiry":identify(dev);return 0
            return probe(dev)
    except (OSError,RuntimeError,ValueError,EOFError) as e:
        print("STOP:",e,file=sys.stderr);return 1
    except KeyboardInterrupt:
        print("Stopped.");return 130

if __name__=="__main__":sys.exit(main())
