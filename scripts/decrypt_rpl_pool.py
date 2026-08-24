#!/usr/bin/env python3
"""
Offline decryptor for the "rpl" string pools in SberBank FamilyBudget 17.7.0.

The app packs sensitive strings into encrypted pools that are decrypted at
startup (byte arithmetic in an ObjC +load method) and then addressed through a
static (start,end) offsets table. This script decrypts pool #1 statically.

Mechanism (see findings/07-strings-pool.md):
  +[Loops29Setbacksits load]  @ 0x10000400c  (runs before main()/start())
      pool  @ vm 0x11857BF78 (__data), length 0x5BE7 (23 527 bytes)
      for i in range(len):
          t   = ((i >> 2) * 0x20820821) >> 33     # 64-bit, then LSR 33
          b[i] = (b[i] - i - (t & 0xFC) - 0x23) & 0xFF
      rpl_state(0x118586490) = {1, offsets_table=0x113BBC248, pool}

  Offsets table: u32 pairs (start, end) into the decrypted pool.
  Accessors build Swift/NSString slices: pool[start:end].

Usage:
  python3 decrypt_rpl_pool.py /path/to/FamilyBudget [--strings]
  python3 decrypt_rpl_pool.py --push-ext /path/to/PushNotificationsContentExtension

Two pool formulas known (constants are per-module):
  main FamilyBudget:            b[i] = enc[i] - i - ((((i>>2)*0x20820821)>>33)&0xFC) - 0x23
  PushNotificationsContentExt:  b[i] = enc[i] + 19*(i//19) - i - 0x52
"""

import struct
import sys

POOL_VM   = 0x11857BF78
POOL_LEN  = 0x5BE7
OFFS_VM   = 0x113BBC248

PUSH_POOL_VM  = 0x101E9C050
PUSH_POOL_LEN = 8182


def section_map(lines):
    sects = []
    for i, l in enumerate(lines):
        if l.strip().startswith('addr 0x'):
            try:
                a = int(l.split('0x')[1], 16)
                sz = int(lines[i + 1].split('0x')[1], 16)
                off = None
                for j in range(i + 2, i + 6):
                    if lines[j].strip().startswith('offset'):
                        off = int(lines[j].split()[1])
                        break
                if off is not None:
                    sects.append((a, sz, off))
            except Exception:
                pass
    return sects


def vm2file(sects, va):
    for a, sz, off in sects:
        if a <= va < a + sz:
            return off + (va - a)
    return None


def decrypt(enc: bytes) -> bytes:
    out = bytearray(len(enc))
    for i, b in enumerate(enc):
        t = ((i >> 2) * 0x20820821) >> 33
        out[i] = (b - i - (t & 0xFC) - 0x23) & 0xFF
    return bytes(out)


def decrypt_push(enc: bytes) -> bytes:
    out = bytearray(len(enc))
    for i, b in enumerate(enc):
        out[i] = (b + 19 * (i // 19) - i - 0x52) & 0xFF
    return bytes(out)


def main():
    if '--push-ext' in sys.argv:
        path = sys.argv[sys.argv.index('--push-ext') + 1]
        import subprocess
        lines = subprocess.run(['otool', '-l', path],
                               capture_output=True, text=True).stdout.splitlines()
        sects = section_map(lines)
        with open(path, 'rb') as f:
            fo = vm2file(sects, PUSH_POOL_VM)
            f.seek(fo)
            sys.stdout.buffer.write(decrypt_push(f.read(PUSH_POOL_LEN)))
        return

    path = sys.argv[1]
    import subprocess
    lines = subprocess.run(['otool', '-l', path],
                           capture_output=True, text=True).stdout.splitlines()
    sects = section_map(lines)
    with open(path, 'rb') as f:
        fo = vm2file(sects, POOL_VM)
        f.seek(fo)
        pool = decrypt(f.read(POOL_LEN))
        fo2 = vm2file(sects, OFFS_VM)
        f.seek(fo2)
        odata = f.read(0x4000)

    if '--strings' in sys.argv:
        import re
        for s in re.findall(rb'[\x20-\x7e]{4,}', pool):
            print(s.decode())
        return

    # dump strings via the offsets table (exact boundaries)
    n = len(odata) // 8
    ents = struct.unpack(f'<{n * 2}I', odata[:n * 8])
    for idx in range(n):
        s, e = ents[idx * 2], ents[idx * 2 + 1]
        if e > s and e <= len(pool):
            print(f'{idx*8:#06x}  {pool[s:e]!r}')


if __name__ == '__main__':
    main()
