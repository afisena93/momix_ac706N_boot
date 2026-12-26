#!/usr/bin/env python3
"""BR29 RAM stage v0.4 — Windows x64.

Only INQUIRY, fixed FD07 RAM reads and FB06 writes for the exact verified
BR29 SDK loader payload, from 0x102000 to 0x107DFF in 512-byte blocks.
Requires successful v0.3 first block in the current boot session.
No jump, flash read/write/erase, key access or driver changes.
Full RAM range is based on SDK, not a confirmed BR29 memory map.
Stop on any mismatch; no automatic retries. Power-cycle discards RAM.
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
BLOCK_SIZE = 512
BLOCK_COUNT = 47
END = BASE + BLOCK_COUNT * BLOCK_SIZE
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
    if not (n==512 and BASE<=a<END and (a-BASE)%512==0) and (a,n)!=(BASE+256,256):
        raise ValueError("RAM read outside fixed test allowlist")
    return (b"\xfd\x07"+struct.pack(">IH",a,n)).ljust(16,b"\xff")

ALLOWED = {INQUIRY:36, cdb_read(BASE+256,256):256}
ALLOWED.update({cdb_read(a,512):512 for a in range(BASE,END,512)})
CONTAINER_SHA = "48a7a43e46a4b9b74f28083fc9efd2e118d5f91e68023a08a58c76de8c512f8a"
PAYLOAD_SHA = "0c3ae354b9d31901c7ad91f65ac1b459e8fd0c9366bbe80f4ff36819d7533ad5"
BLOCK_SHA = "6c8999451efcaee79f407a4fce5c7560cc854cdd3fa018e08976b492ff9c6d7f"
WRITE_CDB = bytes.fromhex("fb0600102000020000fd03ffffffffff")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def loader_payload(path):
    blob = Path(path).read_bytes()
    if len(blob) == 24256 and sha(blob) == CONTAINER_SHA:
        blob = blob[192:]
    if len(blob) != 24064 or sha(blob) != PAYLOAD_SHA:
        raise ValueError("Loader payload size/SHA256 does not match verified BR29 SDK file")
    first = blob[:512]
    if sha(first) != BLOCK_SHA or write_cdb(BASE,first) != WRITE_CDB:
        raise ValueError("First-block verification failed")
    return blob

def write_cdb(address,block):
    if len(block)!=512 or not BASE<=address<END or (address-BASE)%512:
        raise ValueError("RAM block outside fixed SDK range")
    return (b"\xfb\x06"+struct.pack(">IH",address,len(block))+b"\x00"+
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
    def __init__(self,path,payload=None):
        self.writes = permitted_writes(payload) if payload is not None else {}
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
        # Writes are limited to exact SDK payload blocks in the fixed RAM range.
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
              self.writes.get(cdb) != out):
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

def permitted_writes(payload):
    if len(payload)!=BLOCK_COUNT*BLOCK_SIZE or sha(payload)!=PAYLOAD_SHA:
        raise ValueError("Unverified SDK payload; no writes permitted")
    return {write_cdb(BASE+i,payload[i:i+512]):payload[i:i+512]
            for i in range(0,len(payload),512)}

def verify_pass(dev, payload):
    encoded=bytearray()
    decoded=bytearray()
    for i in range(BLOCK_COUNT):
        addr=BASE+i*512
        got=dev.transfer(cdb_read(addr,512),512)
        if got!=payload[i*512:(i+1)*512]:
            raise RuntimeError(f"Whole-image readback mismatch at block {i+1}/47, 0x{addr:08X}")
        encoded.extend(got)
        decoded.extend(mengli(got))
    expected_decoded=b"".join(mengli(payload[i:i+512]) for i in range(0,len(payload),512))
    if sha(encoded)!=PAYLOAD_SHA or sha(decoded)!=sha(expected_decoded):
        raise RuntimeError("Whole-image hash mismatch")
    print("RAM_ENCODED_SHA256:",sha(encoded))
    print("RAM_DECODED_SHA256:",sha(decoded))
    print("FULL_RAM_VERIFY: VERIFIED (47/47 blocks)")

def stage(dev,payload,confirm=input):
    identify(dev)
    first=payload[:512]
    print(f"Fixed candidate RAM range: 0x{BASE:08X}..0x{END-1:08X}")
    print("SDK encoded payload SHA256:",sha(payload))
    if confirm("Type CHECK for read-only preflight: ").strip()!="CHECK":
        print("Cancelled.");return 1
    a=dev.transfer(cdb_read(BASE,512),512)
    b=dev.transfer(cdb_read(BASE+256,256),256)
    c=dev.transfer(cdb_read(BASE,512),512)
    result=classify(a,b,c)
    print("ROM_PREFLIGHT:",result)
    if result!="MENGLI_PER_REQUEST_MATCH" or a!=first:
        raise RuntimeError("First block not verified in current boot. Run v0.3 first; no upload.")
    print("BLOCK 01/47 VERIFIED; existing block will not be rewritten.")
    print("The next operation stages the remaining 46 exact SDK blocks to candidate RAM.")
    print("No jump, no flash command. Stop immediately on any mismatch.")
    if confirm("Type STAGE47 to continue: ").strip()!="STAGE47":
        print("Cancelled; no additional upload.");return 1
    written=0
    for i in range(1,BLOCK_COUNT):
        addr=BASE+i*512
        expected=payload[i*512:(i+1)*512]
        # Print address BEFORE write: useful if transfer hangs.
        print(f"BLOCK {i+1:02d}/47 RAM 0x{addr:08X} uploading...",flush=True)
        dev.transfer(write_cdb(addr,expected),512,out=expected)
        actual=dev.transfer(cdb_read(addr,512),512)
        if actual!=expected:
            raise RuntimeError(f"Immediate readback mismatch at block {i+1}/47; NO RETRY")
        written+=1
        print(f"BLOCK {i+1:02d}/47 VERIFIED",flush=True)
    print("All immediate block verifications passed; starting independent full readback.")
    verify_pass(dev,payload)
    print(f"STAGE47_RESULT: VERIFIED; additional blocks written={written}")
    print("NO JUMP or flash command sent. Keep power connected only if proceeding later.")
    return 0

def selftest(payload):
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
    assert len(ALLOWED)==49
    assert WRITE_CDB.hex()=="fb0600102000020000fd03ffffffffff"
    assert len(WRITE_CDB)==16
    assert write_cdb(BASE,payload[:512])==WRITE_CDB
    assert len(permitted_writes(payload))==47
    assert write_cdb(END-512,payload[-512:])[:8].hex()=="fb0600107c000200"
    try: permitted_writes(bytes(len(payload)))
    except ValueError: pass
    else: raise AssertionError("wrong payload accepted")
    try: write_cdb(END,payload[:512])
    except ValueError: pass
    else: raise AssertionError("out of range accepted")
    if C.sizeof(C.c_void_p)==8:
        assert C.sizeof(SPTD)==56 and Packet.sense.offset==56
    class Mock:
        def __init__(self, corrupt=False):
            self.memory={BASE:payload[:512]}
            self.writes=0
            self.corrupt=corrupt
        def transfer(self,cdb,n,out=None):
            if cdb==INQUIRY:
                return bytes(8)+b"BR29    "+b"UBOOT1.00       "+b"1.00"
            adr=int.from_bytes(cdb[2:6],"big")
            if out is not None:
                assert permitted_writes(payload)[cdb]==out
                self.memory[adr]=out
                self.writes+=1
                return
            if cdb==cdb_read(BASE+256,256):
                return mengli(mengli(self.memory[BASE])[256:])
            if self.corrupt and adr==BASE+512:
                return bytes(512)
            return self.memory[adr]
    import contextlib,io
    m=Mock()
    answers=iter(("CHECK","STAGE47"))
    with contextlib.redirect_stdout(io.StringIO()):
        assert stage(m,payload,lambda _: next(answers))==0
    assert m.writes==46
    m=Mock(corrupt=True)
    answers=iter(("CHECK","STAGE47"))
    with contextlib.redirect_stdout(io.StringIO()):
        try: stage(m,payload,lambda _: next(answers))
        except RuntimeError: pass
        else: raise AssertionError("mismatch accepted")
    assert m.writes==1
    print("SELFTEST PASS: exact range, payload validation, 47-block mock, mismatch stop, x64 ABI")
    print("No physical USB test performed.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["inquiry","stage47","verify","selftest","inspect"])
    p.add_argument("--device")
    p.add_argument("--loader", help="SDK br29loader.bin or exact extracted payload")
    a=p.parse_args()
    try:
        payload=None
        if a.action!="inquiry":
            if not a.loader: raise ValueError("--loader required")
            payload=loader_payload(a.loader)
            print("SDK loader SHA256 verified; 47 fixed 512-byte blocks")
            if a.action=="selftest":
                selftest(payload);return 0
            if a.action=="inspect":
                print(f"RAM range: 0x{BASE:08X}..0x{END-1:08X}")
                print("First CDB:",write_cdb(BASE,payload[:512]).hex(" "))
                print("Last CDB: ",write_cdb(END-512,payload[-512:]).hex(" "))
                print("OFFLINE_INSPECT_OK: no USB access.");return 0
        if not a.device:raise ValueError("--device is required; obtain current path from jldevfind.py")
        with WindowsSCSI(a.device,payload if a.action=="stage47" else None) as dev:
            if a.action=="inquiry":identify(dev);return 0
            if a.action=="verify":
                identify(dev);verify_pass(dev,payload);return 0
            return stage(dev,payload)
    except (OSError,RuntimeError,ValueError,EOFError) as e:
        print("STOP:",e,file=sys.stderr);return 1
    except KeyboardInterrupt:
        print("Stopped.");return 130

if __name__=="__main__":sys.exit(main())


