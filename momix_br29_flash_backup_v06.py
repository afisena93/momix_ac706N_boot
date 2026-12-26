#!/usr/bin/env python3
"""MOMIX BR29 flash backup v0.6 — Windows x64, standard library only.

For the already-active SDK loader only. No activation, key query/unlock,
RAM write, flash write, erase, or reset. Only SCSI INQUIRY, FC0A, FC0B,
and bounded FD05 read requests. No automatic retries.
A matching dump is evidence of consistent loader-returned bytes, NOT
proof of raw physical flash representation or restorability.
"""
import argparse
import ctypes as C
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

SIZE=524288
BLOCK=512
SAMPLES=(0x0,0x1000,0x10000,0x40000,0x7fe00)
INQUIRY=bytes.fromhex("12 00 00 00 24 00")
IDENT=("BR29","UBOOT1.00","1.00")
ONLINE=bytes.fromhex("fc0a")+b"\xff"*14
READ_ID=bytes.fromhex("fc0b")+b"\xff"*14

def flash_cdb(addr,n):
    if not (0<=addr<SIZE and addr+n<=SIZE and
            ((n==BLOCK and addr%BLOCK==0) or
             (n==256 and addr in tuple(x+256 for x in SAMPLES)))):
        raise ValueError("FD05 read outside fixed allowlist")
    return (b"\xfd\x05"+struct.pack(">IH",addr,n)).ljust(16,b"\xff")

READS={flash_cdb(a,BLOCK):BLOCK for a in range(0,SIZE,BLOCK)}
READS.update({flash_cdb(a+256,256):256 for a in SAMPLES})

def sha(data):
    return hashlib.sha256(data).hexdigest()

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
        self.allowed = {INQUIRY:36,ONLINE:16,READ_ID:16}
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
        # IOCTL needs handle access flags; every command uses DATA_IN.
        self.h=self.open(path,0xc0000000,3,None,3,0,None)
        if self.h in (None,C.c_void_p(-1).value):
            raise C.WinError(C.get_last_error())
    def __enter__(self): return self
    def __exit__(self,*_): self.close(self.h)
    def enable_flash(self):
        self.allowed.update(READS)
    def transfer(self,cdb,n):
        if self.allowed.get(cdb)!=n:
            raise ValueError("CDB not permitted in current phase")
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
        s.DataIn=1 # DATA_IN only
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
    if len(b)!=36: raise ValueError("Short inquiry")
    actual=tuple(b[x:y].decode("ascii").strip() for x,y in ((8,16),(16,32),(32,36)))
    print("SCSI identity:"," / ".join(actual))
    if actual!=IDENT: raise RuntimeError("Unexpected identity; no vendor flash reads")
    online=dev.transfer(ONLINE,16)
    print("FC0A:",online.hex(" "))
    if (len(online)!=16 or online[:2]!=ONLINE[:2] or online[2]!=3 or
        int.from_bytes(online[4:8],"little")!=0x00856013):
        raise RuntimeError("Active SPI0 NOR ID 0x00856013 not confirmed; no flash reads")
    rid=dev.transfer(READ_ID,16)
    print("FC0B:",rid.hex(" "))
    if len(rid)!=16 or rid[:2]!=READ_ID[:2] or int.from_bytes(rid[2:5],"big")!=0x008560:
        raise RuntimeError("FC0B cross-check mismatch; no flash reads")
    print("ACTIVE_LOADER_NOR: VERIFIED 85 60 13 / 524288 bytes")
    dev.enable_flash()

def read_block(dev,addr,n=BLOCK):
    d=dev.transfer(flash_cdb(addr,n),n)
    if len(d)!=n: raise RuntimeError(f"Short FD05 at 0x{addr:06X}")
    return d

def probe(dev):
    seen=[]
    for a in SAMPLES:
        x=read_block(dev,a)
        t=read_block(dev,a+256,256)
        y=read_block(dev,a)
        if x!=y or x[256:]!=t:
            raise RuntimeError(f"Probe mismatch at 0x{a:06X}; do not dump")
        print(f"SAMPLE 0x{a:06X}: SHA256={sha(x)} unique_bytes={len(set(x))}")
        seen.append(x)
    if len(set(seen))<2 or not any(len(set(x))>1 for x in seen):
        raise RuntimeError("Probe data appears constant/aliased/blank; no dump")
    print("FLASH_PROBE: CONSISTENT; FD05 sample overlap and repeat verified")
    return dict(zip(SAMPLES,seen))

def read_image(dev,reverse=False):
    out=bytearray(SIZE)
    addresses=range(SIZE-BLOCK,-1,-BLOCK) if reverse else range(0,SIZE,BLOCK)
    for i,a in enumerate(addresses,1):
        out[a:a+BLOCK]=read_block(dev,a)
        if i%128==0:
            print(f"PASS {'B' if reverse else 'A'}: {i*BLOCK}/{SIZE} bytes",flush=True)
    return bytes(out)

def verify_pair(a,b,samples):
    if len(a)!=SIZE or len(b)!=SIZE:
        raise RuntimeError("Image length mismatch")
    if a!=b:
        pos=next(i for i,(x,y) in enumerate(zip(a,b)) if x!=y)
        raise RuntimeError(f"Two passes differ at 0x{pos:06X}; no verified output")
    if any(a[addr:addr+BLOCK]!=data for addr,data in samples.items()):
        raise RuntimeError("Full image differs from earlier probe")
    if len(set(a))<=1 or len({a[i:i+BLOCK] for i in range(0,SIZE,BLOCK)})<=1:
        raise RuntimeError("Image appears entirely constant or repeated")
    return sha(a)

def output_dir(path):
    p=Path(path)
    if p.is_absolute() or p.drive or p.anchor or ".." in p.parts or not p.name:
        raise ValueError("--out-dir must be a new relative directory under current folder")
    resolved=p.resolve()
    if Path.cwd().resolve() not in resolved.parents:
        raise ValueError("Output directory escapes current folder")
    if resolved.exists() or not resolved.parent.is_dir():
        raise ValueError("Use a new directory whose parent already exists")
    return resolved

def save_pair(dest,a,b,digest):
    dest.mkdir(exist_ok=False)
    for name,blob in (("momix_original_A.bin",a),("momix_original_B.bin",b)):
        p=dest/name
        with p.open("xb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        if p.stat().st_size!=SIZE or sha(p.read_bytes())!=digest:
            raise RuntimeError(f"Local file verification failed: {p}")
    meta={"format":"BR29 loader-returned FD05 bytes (not proven raw physical flash)",
          "tool":"v0.6","utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
          "jedec_id":"856013","bytes":SIZE,"pass_A_sha256":digest,
          "pass_B_sha256":digest,"passes":"ascending and descending, byte identical",
          "device_commands":"INQUIRY FC0A FC0B FD05 only"}
    with (dest/"backup_manifest.json").open("x",encoding="utf-8") as f:
        json.dump(meta,f,indent=2)
        f.write("\n")
    print("BACKUP_RESULT: VERIFIED_DOUBLE_READ")
    print("SIZE:",SIZE)
    print("SHA256:",digest)
    print("OUTPUT_DIRECTORY:",dest)
    print("No host flash write/erase, key, RAM upload, jump or reset sent.")

def backup(dev,dest,confirm=input):
    identify(dev)
    samples=probe(dev)
    if confirm("Type BACKUP to read all 524288 bytes twice: ").strip()!="BACKUP":
        print("Cancelled; no full dump.")
        return 1
    a=read_image(dev)
    b=read_image(dev,reverse=True)
    digest=verify_pair(a,b,samples)
    save_pair(dest,a,b,digest)
    return 0

def selftest():
    import contextlib,io,tempfile
    assert flash_cdb(0,512).hex()=="fd05000000000200ffffffffffffffff"
    assert flash_cdb(0x7fe00,512).hex()=="fd050007fe000200ffffffffffffffff"
    assert len(READS)==1029
    for addr,n in ((-512,512),(SIZE,512),(0,1024),(1,512)):
        try: flash_cdb(addr,n)
        except ValueError: pass
        else: raise AssertionError("Out-of-range read accepted")
    image=b"".join(hashlib.sha256(struct.pack(">I",i)).digest() for i in range(SIZE//32))
    class Mock:
        def __init__(self,wrong=False,blank=False):
            self.enabled=False; self.wrong=wrong;self.blank=blank
        def enable_flash(self): self.enabled=True
        def transfer(self,cdb,n):
            if cdb==INQUIRY:
                return bytes(8)+b"BR29    "+b"UBOOT1.00       "+b"1.00"
            if cdb==ONLINE:
                return bytes.fromhex("fc0a031013608500")+bytes(8)
            if cdb==READ_ID:
                return bytes.fromhex("fc0b008560")+bytes(11)
            assert self.enabled and READS.get(cdb)==n
            a=int.from_bytes(cdb[2:6],"big")
            if self.blank: return b"\xff"*n
            x=image[a:a+n]
            return bytes([x[0]^1])+x[1:] if self.wrong and a==0x100 else x
    with contextlib.redirect_stdout(io.StringIO()):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/"backup"
            assert backup(Mock(),dest,lambda _:"BACKUP")==0
            assert (dest/"momix_original_A.bin").read_bytes()==image
            assert (dest/"momix_original_B.bin").read_bytes()==image
            for m in (Mock(wrong=True),Mock(blank=True)):
                identify(m)
                try: probe(m)
                except RuntimeError: pass
                else: raise AssertionError("bad sample accepted")
        try: verify_pair(image,image[:-1]+bytes([image[-1]^1]),{})
        except RuntimeError: pass
        else: raise AssertionError("bad full pass accepted")
    if C.sizeof(C.c_void_p)==8:
        assert C.sizeof(SPTD)==56 and Packet.sense.offset==56
    print("SELFTEST PASS: fixed address range, mock double backup, mismatch/blank rejection, x64 ABI")
    print("No physical USB test performed.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["selftest","probe","backup"])
    p.add_argument("--device")
    p.add_argument("--out-dir")
    a=p.parse_args()
    try:
        if a.action=="selftest":selftest();return 0
        if not a.device:raise ValueError("--device required; use active loader path")
        if a.action=="backup":
            if not a.out_dir:raise ValueError("--out-dir required")
            dest=output_dir(a.out_dir)
        with WindowsSCSI(a.device) as dev:
            if a.action=="probe":
                identify(dev);probe(dev);return 0
            return backup(dev,dest)
    except (OSError,RuntimeError,ValueError,EOFError) as e:
        print("STOP:",e,file=sys.stderr)
        print("No automatic retry, reset or unlock. Any partial output is NOT verified.",file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped. Any partial output is NOT verified.");return 130

if __name__=="__main__":sys.exit(main())

