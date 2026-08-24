# 07 — The "rpl" encrypted string pools (and how to decrypt them statically)

## Short answer to "is there a decryptor?"

**Yes.** Sensitive literals (class names for `UIApplicationMain`, resource names,
analytics keys, alert texts, some endpoint fragments) are packed into encrypted
"rpl" string pools that are decrypted **before `main()`** by a byte-arithmetic
loop in an ObjC `+load` method — and the scheme is fully static-decryptable
(`scripts/decrypt_rpl_pool.py`, tested against the binary).

## Mechanism

### Pool #1 — in-binary, decrypted in `+[Loops29Setbacksits load]` (`0x10000400c`)

```asm
100004034  ADRL  X8, unk_11857BF78          ; encrypted pool in __data
10000403c  MOV   W9, #0x5BE7               ; 23 527 bytes
100004040  MOV   W10, #0x20820821          ; multiplier
10000404c  loop: LSR W12,W16,#2            ; i >> 2
100004050        UMULL X12, W12, W10
100004054        LSR  X12, X12, #0x21      ; >> 33
100004058        AND  W12, W12, #0xFC
10000405c        LDRB W13, [X11]
100004060        SUB  W13, W13, W16        ; - i
100004064        SUB  W12, W13, W12        ; - t
100004068        SUB  W12, W12, #0x23      ; - 35
10000406c        STRB W12, [X11], #1
...
100004098  ; rpl_state @ 0x118586490 = {inited=1, offsets=0x113BBC248, pool}
```

Python equivalent (see `scripts/decrypt_rpl_pool.py`):

```python
t = ((i >> 2) * 0x20820821) >> 33
plain[i] = (enc[i] - i - (t & 0xFC) - 0x23) & 0xFF
```

Accessors (dozens of them, e.g. `start` at `0x100004434`) then do:

```swift
let (s, e) = offsetsTable[idx]          // u32 (start,end) pair
String(bytesNoCopy: pool + s, length: e - s, encoding: .utf8)
```

The state flag has three values: `1` = pool decrypted, `2` = plain C-string
mode, otherwise `"rpl: Strings not inited"` (`0x114c28729`).

### Pool #2 — mmap'd bundle resource (`sub_1126048A8` @ `0x1126048A8`, selector `initializeTextBundles`)

A second pool (`rpl_state @ 0x118589510`) is installed from **two plain files in
a bundle subdirectory**, resolved exactly as (names recovered from pool #1's
offsets table entries `0x78/0x80/0x88`):

```objc
NSString *offs = [mainBundle pathForResource:@"addresses" ofType:nil
                                 inDirectory:@"FilesBundle.bundle"];
NSString *pool = [mainBundle pathForResource:@"content_s"  ofType:nil
                                 inDirectory:@"FilesBundle.bundle"];
// then plain open() + fstat() + mmap() on each UTF8String
// rpl_state = {inited=1, offsets=mmap(addresses), pool=mmap(content_s)}
```

So: **not a hash-named cache file** — a regular bundle resource pair, `mmap`'ed
read-only. If either path resolves to nil, an `NSAssertionHandler` failure is
recorded (`initializeTextBundles`) and the open() fails → state stays
uninitialized and accessors fall back to plain-C-string mode.

Open question resolved: in the shipped .app, `FilesBundle.bundle/` exists
**only inside `PlugIns/CallDirectoryExtension.appex/`** — the main bundle and
the push extension have none *on disk*. The mechanism (confirmed across
binaries): the module's `prepare()` first unpacks the **SberArchive pack**
(push ext: `products_responsive_release.fvr` + `turnout_urinogenous_plastin`,
password from 09) which **writes the FilesBundle into the bundle container**
(`BundleReplacer.replaceBundleResources`), and only then does
`initializeTextBundles` resolve-and-mmap it. The main binary receives its
FilesBundle via the AppX/CDN pipeline the same way. If resolution fails the
code hits `NSAssertionHandler` ("initializeTextBundles") and `exit(1)`.

CallDirectory is the odd one out: it ships `FilesBundle.bundle` **plaintext**
(no in-binary pool #1 decryptor found) — its content (4 9950 B, 979 entries)
includes the `x-token` header name and push-payload attribute keys, dumped in
[`decrypted/`](../decrypted/README.md).

## What pool #1 decryption reveals (146 printable strings)

Highlights (full dump via `decrypt_rpl_pool.py --strings`):

### More protection surface (not in the FP SDK!)

- `"/Applications/InjectionIII.app/Contents/Resources/iOSInjection.bundle"` —
  **InjectionIII tweak-injection detection**
- `"Checks Start"`, `"Checks End"`, `"Checks Valid"`, `"Checks Failed"`,
  `"Dylib Checks Failed Lib"`, `".dylibs"`, `"dylibs"` — a **dylib allow-list /
  integrity check** at startup (separate from FP's `"frida"` substring scan)
- `"appCompromised"` / `"appLogged"` — the verdict flags fed upward
  (Swift-side, not in ObjC metadata)
- `"network restricted"` / `"network unavailable"` alerts +
  `networkRestrictedAlert.*` localization keys

### AppX / SberArchive — stealthy module delivery

- `"SberArchive"`, `"archiveHash.png"`, `"aesKeySalt"`, `"aesIV"`, `"PNGLSB"`,
  `"InAssetsAsImage"`, `"Was passed not png"` — a custom archive format whose
  payload is **AES-encrypted and steganographically embedded into PNG files**
  (LSB), validated by per-part hashes (`prevHash == fileHash`), delivered via
  CDN. Dynamic feature modules (incl. presumably fresh detection rules) ship
  inside images.
- `"app_alpha.json"` / `"app_beta.json"` — per-channel configs.

### Misc

- `UIApplicationMain` principal/delegate class names are hidden in this pool
  (that's why `start` calls the accessor before `UIApplicationMain`).
- UUIDs, analytics log formats (`[📝 Analytics] Event:`), `CCCryptor*`
  wrappers, `MMapArena` custom allocator.

## Assessment

- The cipher is **position-dependent byte arithmetic** — trivially reversible
  once the loop is found; no key material, no white-box. Its purpose is to
  defeat `strings`-triage, and at that it works (none of the above literals are
  visible in the raw binary).
- The deeper win for an analyst: pool strings enumerate **additional
  protections** (InjectionIII, dylib checks, appCompromised verdict) that have
  no plaintext trace anywhere else in the binary.
- Pool #2 (bundle resource) means some strings aren't even in the Mach-O;
  complete coverage requires extracting the bundle resource too.
