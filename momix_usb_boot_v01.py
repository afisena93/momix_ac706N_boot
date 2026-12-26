#!/usr/bin/env python3
"""MOMIX-CAB USB Soft-Key diagnostic v0.1 (Windows 11 x64).

Source for candidate protocol:
https://doc.zh-jieli.com/KDocs/master/ (JL701N音箱问题整理, section 4)
https://blog.skyforever.top/posts/39482 (section 3, host request layout)
No firmware flash/erase, RAM loader, arbitrary command, or driver install.
AC706N/BR29 compatibility is NOT established. Exact probe ACK is required
before optional reset. Run "scan" first, and close audio applications.
"""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from contextlib import contextmanager

PROBE = (0x83, 0x00, 0x00FC, 0x00FE, 8)
ENTER = (0x83, 0x00, 0x00FC, 0x00FE, 0)
ACK = b"\xff" * 8
TIMEOUT = 3000
ERR = {-1:"IO", -2:"INVALID_PARAM", -3:"ACCESS", -4:"NO_DEVICE",
       -5:"NOT_FOUND", -6:"BUSY", -7:"TIMEOUT", -8:"OVERFLOW",
       -9:"PIPE/STALL", -10:"INTERRUPTED", -11:"NO_MEM", -12:"NOT_SUPPORTED"}

def hx(s):
    n = int(s, 16)
    if not 0 <= n <= 0xffff:
        raise argparse.ArgumentTypeError("expected a 16-bit hexadecimal number")
    return n

def pnp():
    """Read Windows PnP metadata (no driver or device changes)."""
    script = r"""$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match '^(USB|USBSTOR|HID)\\' -or
    $_.FriendlyName -match 'MOMIX|UBOOT|JieLi|JLDebug'
} | Select-Object Class,FriendlyName,InstanceId,Status |
    ConvertTo-Json -Depth 3 -Compress"""
    p = subprocess.run(["powershell.exe","-NoProfile","-NonInteractive",
                        "-Command",script], capture_output=True,
                       encoding="utf-8", errors="replace", timeout=45)
    if p.returncode:
        raise RuntimeError("PnP query failed: " + p.stderr.strip())
    items = json.loads(p.stdout or "[]") or []
    return items if isinstance(items, list) else [items]

def pnp_scan():
    for x in pnp():
        print(f"{x.get('Class','')} | {x.get('FriendlyName','')} | "
              f"{x.get('InstanceId','')} | {x.get('Status','')}")
    print("\nLook for MOMIX-CAB and USB\\VID_xxxx&PID_yyyy. "
          "Unplug/replug and compare if the name is unclear.")

class Desc(C.Structure):
    _fields_ = [("bLength",C.c_uint8),("bDescriptorType",C.c_uint8),
        ("bcdUSB",C.c_uint16),("bDeviceClass",C.c_uint8),
        ("bDeviceSubClass",C.c_uint8),("bDeviceProtocol",C.c_uint8),
        ("bMaxPacketSize0",C.c_uint8),("idVendor",C.c_uint16),
        ("idProduct",C.c_uint16),("bcdDevice",C.c_uint16),
        ("iManufacturer",C.c_uint8),("iProduct",C.c_uint8),
        ("iSerialNumber",C.c_uint8),("bNumConfigurations",C.c_uint8)]

class USB:
    """Minimal libusb ABI, 64-bit Windows only."""
    def __init__(self, dll, usbdk):
        if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
            raise RuntimeError("Use Windows 11 and 64-bit Python.")
        path = Path(dll).resolve(strict=True)
        self.lib = C.CDLL(str(path))
        ptr = C.c_void_p
        self.ctx = ptr()
        def bind(name, ret, *args):
            f = getattr(self.lib, "libusb_" + name)
            f.restype, f.argtypes = ret, args
            setattr(self, name, f)
        bind("init",C.c_int,C.POINTER(ptr))
        bind("exit",None,ptr)
        bind("get_device_list",C.c_ssize_t,ptr,C.POINTER(C.POINTER(ptr)))
        bind("free_device_list",None,C.POINTER(ptr),C.c_int)
        bind("get_device_descriptor",C.c_int,ptr,C.POINTER(Desc))
        bind("get_bus_number",C.c_uint8,ptr)
        bind("get_device_address",C.c_uint8,ptr)
        bind("get_port_numbers",C.c_int,ptr,C.POINTER(C.c_uint8),C.c_int)
        bind("open",C.c_int,ptr,C.POINTER(ptr))
        bind("close",None,ptr)
        bind("get_string_descriptor_ascii",C.c_int,ptr,C.c_uint8,
             C.POINTER(C.c_uint8),C.c_int)
        bind("control_transfer",C.c_int,ptr,C.c_uint8,C.c_uint8,C.c_uint16,
             C.c_uint16,C.POINTER(C.c_uint8),C.c_uint16,C.c_uint)
        self.check(self.init(C.byref(self.ctx)), "libusb_init")
        try:
            if usbdk:
                bind("set_option",C.c_int,ptr,C.c_int)
                # Option 1 = LIBUSB_OPTION_USE_USBDK; no variadic arguments.
                self.check(self.set_option(self.ctx,1),"enable UsbDk")
        except BaseException:
            self.exit(self.ctx)
            raise
    @staticmethod
    def check(result, action):
        if result < 0:
            raise RuntimeError(f"{action}: libusb {result} ({ERR.get(result,'unknown')})")
        return result
    @contextmanager
    def devices(self):
        devs = C.POINTER(C.c_void_p)()
        n = self.check(self.get_device_list(self.ctx,C.byref(devs)), "enumerate")
        try:
            records = []
            for i in range(n):
                dev = devs[i]
                d = Desc()
                if self.get_device_descriptor(dev,C.byref(d)) < 0:
                    continue
                ports = (C.c_uint8 * 8)()
                count = self.get_port_numbers(dev, ports, len(ports))
                # Never equate missing topology to a valid physical location.
                path = (f"{self.get_bus_number(dev)}:" +
                        ".".join(str(ports[j]) for j in range(count))) if count > 0 else None
                records.append((dev,d,path,int(self.get_device_address(dev))))
            yield records
        finally:
            self.free_device_list(devs,1)
    @contextmanager
    def handle(self, dev):
        h = C.c_void_p()
        self.check(self.open(dev,C.byref(h)), "open device")
        try:
            yield h
        finally:
            self.close(h)
    def product(self,h,d):
        if not d.iProduct:
            return ""
        b = (C.c_uint8 * 256)()
        n = self.get_string_descriptor_ascii(h,d.iProduct,b,len(b))
        return bytes(b[:n]).decode("ascii","replace") if n > 0 else ""
    def transfer(self,h,spec):
        bm, req, val, idx, length = spec
        if spec not in (PROBE, ENTER):
            raise ValueError("Request not on fixed allowlist")
        # IN request; zero data length deliberately uses NULL, not OUT.
        b = (C.c_uint8 * length)() if length else None
        rc = self.control_transfer(h,bm,req,val,idx,b,length,TIMEOUT)
        return rc, bytes(b[:rc]) if b is not None and rc > 0 else b""
    def shutdown(self):
        self.exit(self.ctx)

def probe_ok(result):
    return result == (8, ACK)

def softkey(transfer, enter=False, confirm=lambda: False):
    result = transfer(PROBE)
    rc, data = result
    print(f"PROBE result={rc} ({ERR.get(rc,'')}) data={data.hex(' ')}")
    if not probe_ok(result):
        print("NO_EXACT_ACK: STOP. No reset sent.")
        return "no_ack"
    print("EXACT_ACK: candidate soft-key protocol responds.")
    if not enter:
        print("Probe only. No reset sent.")
        return "probe_ok"
    if not confirm():
        print("Cancelled. No reset sent.")
        return "cancelled"
    # One request only. A reboot can interrupt the status stage.
    rc, data = transfer(ENTER)
    print(f"ENTRY transfer result={rc} ({ERR.get(rc,'')}). "
          "This is not proof of UBOOT.")
    return "sent"

def watch(usb, path, original, seconds):
    end = time.monotonic() + seconds
    seen = set()
    while time.monotonic() < end:
        with usb.devices() as records:
            for dev,d,p,addr in records:
                if p != path:
                    continue
                key = (d.idVendor,d.idProduct)
                if key == original:
                    continue
                if (key,addr) not in seen:
                    print(f"NEW SAME-PORT ID: {key[0]:04X}:{key[1]:04X} "
                          f"path={p} address={addr}")
                    seen.add((key,addr))
                # Only read descriptor of a same-port, newly enumerated device.
                try:
                    with usb.handle(dev) as h:
                        name = usb.product(h,d)
                except RuntimeError:
                    name = ""
                if "UBOOT1.00" in name.upper():
                    print(f"UBOOT DETECTED at same port: {name}")
                    return 0
        time.sleep(0.5)
    print("UBOOT NOT CONFIRMED by USB product string. Check Device Manager "
          "or run scan; look for a new UBOOT1.00 disk. Do not format it.")
    return 2

def usb_action(a):
    if a.vid is None or a.pid is None or not a.dll:
        raise RuntimeError("Required: --vid HEX --pid HEX --dll PATH "
                           "(use scan to identify the target first).")
    usb = USB(a.dll,a.usbdk)
    try:
        with usb.devices() as records:
            matches = [r for r in records if
                       (r[1].idVendor,r[1].idProduct)==(a.vid,a.pid)
                       and (a.port is None or r[2]==a.port)]
            if len(matches)!=1:
                for _,d,p,addr in matches:
                    print(f"candidate {d.idVendor:04X}:{d.idProduct:04X} "
                          f"port={p} addr={addr}")
                raise RuntimeError(f"{len(matches)} matching devices; need exactly one."
                                   " Disconnect others or specify --port.")
            dev,d,path,addr = matches[0]
            if not path:
                raise RuntimeError("Physical port path unavailable; refusing request.")
            print(f"Target {a.vid:04X}:{a.pid:04X}, port={path}, address={addr}")
            if a.action == "enter":
                # Confirm intended target before even probing; re-probe immediately
                # before entry and require a separate explicit confirmation.
                print("Verify VID/PID in Device Manager. Stop audio playback/recording.")
            with usb.handle(dev) as h:
                name = usb.product(h,d)
                print("USB product:", name or "(descriptor not accessible)")
                if "UBOOT" in name.upper():
                    raise RuntimeError("Already in boot mode; no request sent.")
                # Reject known non-MOMIX product names. Empty string is allowed
                # only with explicit user confirmation of physical identity.
                if name and "MOMIX" not in name.upper().replace("-", ""):
                    raise RuntimeError("Product name does not identify MOMIX.")
                if input("Type MOMIX to confirm target: ").strip() != "MOMIX":
                    print("Cancelled.")
                    return 1
                outcome = softkey(lambda spec: usb.transfer(h,spec),
                               a.action=="enter",
                               lambda: input("Type ENTER to send one reboot request: ").strip()=="ENTER")
        if outcome == "sent":
            return watch(usb,path,(a.vid,a.pid),a.wait)
        return 0 if outcome == "probe_ok" else 1
    finally:
        usb.shutdown()

def selftest():
    assert C.sizeof(Desc)==18
    assert struct.pack("<BBHHH",*PROBE).hex()=="8300fc00fe000800"
    assert struct.pack("<BBHHH",*ENTER).hex()=="8300fc00fe000000"
    def trial(reply, enter, consent, expected):
        calls=[]
        def fake(spec):
            calls.append(spec)
            return reply if spec==PROBE else (-4,b"")
        softkey(fake,enter,lambda:consent)
        assert calls==expected,(calls,expected)
    trial((8,ACK),False,True,[PROBE])
    trial((8,ACK),True,False,[PROBE])
    trial((8,ACK),True,True,[PROBE,ENTER])
    trial((8,b"\x00"*8),True,True,[PROBE])
    trial((2,b"\xff"*2),True,True,[PROBE])
    trial((-9,b""),True,True,[PROBE])
    trial((-3,b""),True,True,[PROBE])
    print("PASS: 7 mocked state-machine cases; two USB setup packets; descriptor layout.")
    print("No hardware accessed. Not a Windows/USB integration test.")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["scan","probe","enter","selftest"])
    p.add_argument("--vid",type=hx)
    p.add_argument("--pid",type=hx)
    p.add_argument("--dll",help="absolute path to trusted x64 libusb-1.0.dll")
    p.add_argument("--usbdk",action="store_true",help="use existing UsbDk backend; does not install it")
    p.add_argument("--port",help="exact bus:port.path if multiple matches")
    p.add_argument("--wait",type=int,default=20,choices=range(5,61),metavar="5..60")
    a=p.parse_args()
    try:
        if a.action=="selftest":
            selftest()
        elif a.action=="scan":
            if os.name!="nt":
                raise RuntimeError("scan requires Windows.")
            pnp_scan()
        else:
            return usb_action(a)
    except (RuntimeError,OSError,ValueError,EOFError,subprocess.SubprocessError) as e:
        print("STOP:",e,file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled; check Device Manager if reset had already been sent.")
        return 130
    return 0

if __name__=="__main__":
    sys.exit(main())
