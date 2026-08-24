#!/usr/bin/env python3
"""
SberArchive pack toolkit — everything confirmed so far (see findings/10).

Confirmed:
  header:  [32B sha256][u64 size][u32 ts][u32 flags]
  crypto:  AES-256-CBC+PKCS7, key = PBKDF2-HMAC-SHA256(packPassword, salt8, 10000, 32)
           per-element 24B clear header IV[16]||salt[8]
  password (build-global, both binaries):
           tA06KRWEoouJQNapuTEKDZu4WGrXFc7VS5rtQttN07tuX

Usage:
  python3 pack_toolkit.py info <manifest.bin>          # parse confirmed header
  python3 pack_toolkit.py probe <manifest> [piece]     # try every framing
  python3 pack_toolkit.py decrypt <manifest> <keyOff> <ctOff>   # manual attempt
"""

import struct
import sys
from hashlib import pbkdf2_hmac

PASSWORD = b'tA06KRWEoouJQNapuTEKDZu4WGrXFc7VS5rtQttN07tuX'
ROUNDS, DKLEN = 10_000, 32


def derive(salt: bytes, password: bytes = PASSWORD) -> bytes:
    return pbkdf2_hmac('sha256', password, salt, ROUNDS, DKLEN)


def info(path):
    d = open(path, 'rb').read()
    import datetime
    h = d[0:32].hex()
    size = struct.unpack('<Q', d[0x20:0x28])[0]
    ts = struct.unpack('<I', d[0x28:0x2C])[0]
    flags = struct.unpack('<I', d[0x2C:0x30])[0]
    when = datetime.datetime.utcfromtimestamp(ts) if 1_500_000_000 < ts < 2_000_000_000 else '?'
    print(f'{path}: {len(d)} B')
    print(f'  sha256 : {h}')
    print(f'  size   : {size} ({size:#x})')
    print(f'  ts     : {ts:#x} = {when}')
    print(f'  flags  : {flags:#010x}')
    print(f'  body   : {len(d)-0x30} bytes')


def try_decrypt(blob, key_off, ct_off, password=PASSWORD, n=64, enc=False):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv, salt = blob[key_off:key_off+16], blob[key_off+16:key_off+24]
    if len(iv) < 16 or len(salt) < 8:
        return None
    key = derive(salt, password)
    op = Cipher(algorithms.AES(key), modes.CBC(iv))
    c = op.encryptor() if enc else op.decryptor()
    nn = min(n, (len(blob) - ct_off) // 16 * 16)
    if nn < 16:
        return None
    return c.update(blob[ct_off:ct_off+nn]) + c.finalize()


def probe(manifest, piece=None):
    blobs = [('manifest', open(manifest, 'rb').read())]
    if piece:
        blobs.append(('piece', open(piece, 'rb').read()))
    for name, b in blobs:
        best = []
        for pw_name, pw in (('packpwd', PASSWORD), ('hdr-sha256', b[0:32])):
            for ko in range(0, min(0x100, len(b) - 40)):
                for co in {ko + 24, 0x30, 0x44}:
                    for enc in (False, True):
                        pt = try_decrypt(b, ko, co, pw, enc=enc)
                        if pt is None:
                            continue
                        sc = sum(1 for x in pt[:20] if 32 <= x < 127 or x in (9, 10, 13))
                        u32 = struct.unpack('<I', pt[:4])[0]
                        structured = 0 < u32 < 0x10000 and pt[4] < 8
                        best.append((sc + 10 * structured,
                                     f'{name} pw={pw_name} key@{ko:#x} ct@{co:#x} '
                                     f'{"enc" if enc else "dec"}', pt[:32]))
        top = sorted(best, reverse=True)[:5]
        print(f'== {name}: top candidates')
        for sc, label, pt in top:
            print(f'  {sc:3d} {label} {pt}')


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'info'
    if cmd == 'info':
        info(sys.argv[2])
    elif cmd == 'probe':
        probe(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    elif cmd == 'decrypt':
        b = open(sys.argv[2], 'rb').read()
        pt = try_decrypt(b, int(sys.argv[3], 0), int(sys.argv[4], 0))
        print(pt)
