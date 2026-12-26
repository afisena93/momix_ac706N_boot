#!/usr/bin/env python3
"""BR29 loader activation probe v0.5 — Windows x64.

Preflight checks current BR29 identity, cipher and all 47 staged blocks.
One optional experimental FB08 jump (fixed SDK-derived candidate 0x0081).
After confirmed jump, only FC0A/FC0B identification commands are sent.
No host flash write/erase, RAM upload, key access, reset or flash read.
Opaque SDK loader initialization may have undocumented flash side effects.
Do not activate if zero risk of flash changes is mandatory.
Never retry an ambiguous jump in the same boot session.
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
DECODED_SHA = "cfb01409c7124fc14637fd9d7b7895c936fac7601b7608a1f3f13c8f42108671"
JUMP_ARG = 0x0081
JUMP = (b"\xfb\x08"+struct.pack(">IH",BASE,JUMP_ARG)).ljust(16,b"\xff")
ONLINE = b"\xfc\x0a"+b"\xff"*14
READ_ID = b"\xfc\x0b"+b"\xff"*14

def sha(data):
    return hashlib.sha256(data).hexdigest()

def loader_payload(path):
    blob = Path(path).read_bytes()
    if len(blob) == 24256 and sha(blob) == CONTAINER_SHA:
        blob = blob[192:]
    if len(blob) != 24064 or sha(blob) != PAYLOAD_SHA:
        raise ValueError("Loader payload size/SHA256 does not match verified BR29 SDK file")
    first = blob[:512]
    if sha(first) != BLOCK_SHA:
        raise ValueError("First-block verification failed")
    return blob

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
        self.allowed = dict(ALLOWED)
        self.phase = "ROM"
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
    def arm(self):
        if self.phase!="ROM": raise RuntimeError("Cannot arm twice")
        self.phase="ARMED"
        self.allowed={JUMP:16}
    def enable_online(self):
        if self.phase!="JUMP_SENT": raise RuntimeError("Jump not attempted")
        self.phase="ONLINE"
        self.allowed={ONLINE:16}
    def enable_read_id(self):
        if self.phase!="ONLINE": raise RuntimeError("Online query not completed")
        self.phase="ID"
        self.allowed={READ_ID:16}
    def transfer(self,cdb,n):
        if self.allowed.get(cdb)!=n:
            raise ValueError("CDB not permitted in current phase")
        if cdb==JUMP:
            self.phase="JUMP_SENT"
            self.allowed={}
        if cdb in (ONLINE,READ_ID):
            self.allowed={}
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
        s.DataIn=1 # DATA_IN only; FB08 still executes code
        s.DataTransferLength=n
        s.TimeOutValue=30 if cdb==JUMP else 5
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
    if sha(encoded)!=PAYLOAD_SHA or sha(decoded)!=sha(expected_decoded) or sha(decoded)!=DECODED_SHA:
        raise RuntimeError("Whole-image hash mismatch")
    print("RAM_ENCODED_SHA256:",sha(encoded))
    print("RAM_DECODED_SHA256:",sha(decoded))
    print("FULL_RAM_VERIFY: VERIFIED (47/47 blocks)")

def preflight(dev,payload):
    identify(dev)
    first=dev.transfer(cdb_read(BASE,512),512)
    tail=dev.transfer(cdb_read(BASE+256,256),256)
    again=dev.transfer(cdb_read(BASE,512),512)
    if first!=payload[:512] or classify(first,tail,again)!="MENGLI_PER_REQUEST_MATCH":
        raise RuntimeError("Current ROM mode/staged first block not verified. No jump.")
    verify_pass(dev,payload)
    print("ACTIVATION_PREFLIGHT: VERIFIED")

def reply(dev,cdb):
    r=dev.transfer(cdb,16)
    print("RESPONSE",cdb[:2].hex().upper()+":",r.hex(" "))
    if len(r)!=16 or r[:2]!=cdb[:2]:
        raise RuntimeError("Missing exact response opcode; STOP; do not retry jump")
    return r

def online_fields(r):
    if len(r)!=16 or r[:2]!=b"\xfc\x0a":
        raise ValueError("Invalid FC0A response")
    return r[2],int.from_bytes(r[4:8],"little")

def activate(dev,payload,confirm=input):
    preflight(dev,payload)
    print("Candidate FB08 ARG: 0x0081 (SDK NOR/div8; BR29 unverified)")
    print("The binary initialization CAN have undocumented side effects on flash.")
    print("Host sends no erase/write command, but zero flash-change risk cannot be guaranteed.")
    print("If absolute preservation is required, CANCEL and use a verified read-only method.")
    if confirm("Type ACCEPT_LOADER_RISK to send ONE jump, or Enter to cancel: ").strip()!="ACCEPT_LOADER_RISK":
        print("Cancelled; no jump sent.");return 1
    dev.arm()
    print("Sending one FB08; no retry, even after timeout.",flush=True)
    reply(dev,JUMP)
    print("JUMP_ACK: EXACT_OPCODE")
    dev.enable_online()
    online=reply(dev,ONLINE)
    typ,oid=online_fields(online)
    print(f"ONLINE_TYPE: 0x{typ:02X}")
    print(f"ONLINE_DEVICE_ID: 0x{oid:08X}")
    if typ not in (0x03,0x16) or oid in (0,0xffffffff):
        raise RuntimeError("Online NOR not confirmed; stopping before further commands")
    print("NOR_TYPE:", "SPI0" if typ==3 else "SPI1")
    dev.enable_read_id()
    rid=int.from_bytes(reply(dev,READ_ID)[2:5],"big")
    print(f"READ_ID_24BIT: 0x{rid:06X}")
    if rid in (0,0xffffff) or rid!=(oid>>8):
        raise RuntimeError("ID cross-check mismatch; report both raw responses; no further commands")
    print("LOADER_RESULT: NOR_ID_VERIFIED")
    print("No host flash read/write/erase or key command sent. Keep device powered for next step.")
    return 0

def selftest(payload):
    assert JUMP.hex()=="fb08001020000081ffffffffffffffff"
    assert ONLINE.hex()=="fc0affffffffffffffffffffffffffff"
    assert READ_ID.hex()=="fc0bffffffffffffffffffffffffffff"
    assert sha(payload)==PAYLOAD_SHA
    assert sha(b"".join(mengli(payload[i:i+512]) for i in range(0,len(payload),512)))==DECODED_SHA
    if C.sizeof(C.c_void_p)==8:
        assert C.sizeof(SPTD)==56 and Packet.sense.offset==56
    class Mock:
        def __init__(self,bad=False):
            self.phase="ROM";self.jumps=0;self.bad=bad
        def arm(self): self.phase="ARMED"
        def enable_online(self): self.phase="ONLINE"
        def enable_read_id(self): self.phase="ID"
        def transfer(self,cdb,n):
            if cdb==INQUIRY:
                return bytes(8)+b"BR29    "+b"UBOOT1.00       "+b"1.00"
            if cdb==JUMP:
                assert self.phase=="ARMED";self.jumps+=1
                return (b"\x00\x00" if self.bad else b"\xfb\x08")+bytes(14)
            if cdb==ONLINE:
                assert self.phase=="ONLINE"
                return bytes.fromhex("fc0a03ff001840ef")+bytes(8)
            if cdb==READ_ID:
                assert self.phase=="ID"
                return bytes.fromhex("fc0bef4018")+bytes(11)
            assert self.phase=="ROM"
            a=int.from_bytes(cdb[2:6],"big")-BASE
            if n==256:
                return mengli(mengli(payload[:512])[256:])
            return payload[a:a+n]
    import io,contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        m=Mock()
        assert activate(m,payload,lambda _:"")==1 and m.jumps==0
        m=Mock()
        assert activate(m,payload,lambda _:"ACCEPT_LOADER_RISK")==0 and m.jumps==1
        m=Mock(bad=True)
        try: activate(m,payload,lambda _:"ACCEPT_LOADER_RISK")
        except RuntimeError: pass
        else: raise AssertionError("Bad jump response accepted")
        assert m.jumps==1 and m.phase=="ARMED"
    print("SELFTEST PASS: CDBs, hashes, ABI, cancellation, mock activation, invalid ACK stop")
    print("No physical USB test performed.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["inspect","selftest","preflight","activate"])
    p.add_argument("--loader",required=True)
    p.add_argument("--device")
    a=p.parse_args()
    try:
        payload=loader_payload(a.loader)
        print("SDK payload SHA256 verified")
        if a.action=="selftest":
            selftest(payload);return 0
        if a.action=="inspect":
            print("CANDIDATE JUMP CDB:",JUMP.hex(" "))
            print("ARG 0x0081 is inferred, not BR29-hardware-verified.")
            print("OFFLINE_INSPECT_OK: no USB access.");return 0
        if not a.device: raise ValueError("--device required")
        with WindowsSCSI(a.device) as dev:
            if a.action=="preflight":
                preflight(dev,payload);return 0
            return activate(dev,payload)
    except (OSError,RuntimeError,ValueError,EOFError) as e:
        print("STOP:",e,file=sys.stderr)
        print("If FB08 was sent, execution state is unknown; DO NOT retry.",file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Stopped. If FB08 was sent, DO NOT retry.");return 130

if __name__=="__main__":sys.exit(main())

