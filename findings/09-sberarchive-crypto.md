# 09 — SberArchive pack crypto (reversed from the extensions)

## Crypto primitives (fully recovered)

From `sub_101AC6DB4` (push ext) / `sub_101AFCCC0` (call-dir ext) — identical:

```c
// key derivation
key = PBKDF2-HMAC-SHA256(password = packPassword,
                         salt      = 8 bytes from the element header,
                         rounds    = 10 000,
                         dkLen     = 32)

// data decryption  (sub_101AC68A8 / sub_101AFC7B4)
CCCryptorCreate(op = kCCDecrypt, alg = kCCAlgorithmAES,
                options = kCCOptionPKCS7Padding,   // ⇒ AES-256-CBC + PKCS7
                key(32), iv(16))
```

Per encrypted element, `UnarchiveContext` first reads a **24-byte clear header**
via the `nonEncryptedPieceReader`: `IV[16] ‖ salt[8]` — the "archive key"
("Error reading archive key. readCount = N" on short reads; "Invalid number of
keys found, expected one").

## The hardcoded pack password

`+[PCEHelper prepareContentExtension]` (`0x101af1028`, push ext) — the entire
bootstrap in one function:

```objc
// 1) decrypt its own rpl pool (see below)
// 2) prepare the resource pack — password in PLAINTEXT CFSTR:
[PNTExtensionsResourcesPreparer
    createWith:nil
    packPassword:@"tA06KRWEoouJQNapuTEKDZu4WGrXFc7VS5rtQttN07tuX"];
[preparer prepare];
// 3) then FilesBundle-style open+mmap of addresses/content_s (rpl pool #2)
//    and exit(1) if anything fails
```

The CallDirectory and Service extensions carry the same framework but **no
plaintext password** — their passwords live elsewhere (own pool / passed in).

## Push-extension rpl pool #1 (second formula)

`+[PCEHelper prepareContentExtension]` in-lines its own decryptor loop
(8 182 bytes @ `0x101E9C050`):

```python
plain[i] = (enc[i] + 19 * (i // 19) - i - 0x52) & 0xFF
```

(Constants differ per module — main binary uses the `-i - t&0xFC - 0x23`
variant; see `scripts/decrypt_rpl_pool.py --push-ext`.)

Decrypted, the pool contains the **SberArchive framework strings + the
word-salad name dictionary** (`products`, `responsive`, `release`, `turnout`,
… are dictionary words): file names like `products_responsive_release.fvr` and
`turnout_urinogenous_plastin` are produced by
`_PartsInfoNameGenerator` / `StringSeededRandomWordGenerator` (seeded, so
deterministic per build).

## Swift module map (symbols intact in extensions)

```
SberArchive.BundleReplacer        prepareAndCreateForBundleAPI(from:bundleID:)
                                   replaceBundleResources(from:to:)   ← «Замена main бандла»
SberArchive.UnarchiveContext      init(archiveURL:destinationURL:isArchiveSplitMode:options:)
                                   open()  -> (Decision, size: UInt64)
                                   update() / unarchive() / finalize()
                                   Options.PNGLSBStub                  ← PNG-LSB stego mode
BluePill.UpTheySplitGoing          PartsInfo model (ivars: WomanIsDoors, PlanningABecauseA,
                                   MoreAppraisalIn, BusinessWork, … — obfuscated JSON fields)
BluePill.PartsUpOfThose            parts collection
```

## The `products_responsive_release.fvr` file (118 B)

Established: `+0x20` holds a u64 `0x15E9B5` (1 440 501) — almost certainly the
`size: UInt64` returned by `open()` (decompressed payload size; the shipped
`turnout_…` part is 1 183 488 B). Entropy 8.0 → encrypted/compressed.
**Not fully cracked**: no offset layout of `IV‖salt‖CBC-ciphertext` fits 118
bytes (94-byte remainder is not block-aligned), so the manifest container uses
an additional transform (likely the split-mode piece chain or Apple
`compression_stream` — both present in the framework). Open item; the AES key
material and password needed for the payload are already known above.

## Security assessment

- **Password in plaintext CFSTR** in the push extension — one `strings` away.
  Once noticed, the whole pack system falls (PBKDF2 params are fixed).
- PBKDF2 with only 10 000 rounds — fine for 2020-era, weak-ish for a 48-char
  known password anyway (moot: the password is in the binary).
- Per-element 24-byte clear `IV‖salt` headers mean the *metadata* leaks
  structure; content confidentiality rests entirely on the password.
- Split parts + PNG-LSB stego + bundle replacement = solid anti-tamper for the
  *UI/module* layer, defeated by simply reading the password from the binary.

## CDN check (2026-08-24)

`https://gf3iobp0oy.a.trbcdn.net/finobligations/` is **live**:

| Path | Status | Content |
|---|---|---|
| `app.json` / `app_alpha.json` / `app_beta.json` | 200, 15 500 B each (identical, MD5 `2118dd2a…`) | localization for the "financial obligations" web module: `{version:1, defaultLanguage:"en", texts:{…123 keys ru/en}}` — the strings for the encrypted push-UI widget |
| `archiveHash.png`, `*.fvr`, `turnout_…`, `manifest*`, `content_s`, … | 404 | not served at this path |

So the CDN carries the *text* layer of the module in the clear, while the
encrypted pack (`.fvr` + split part) ships inside the .app — per-build seeded
names make blind CDN fetching infeasible, and no URL pointers exist inside the
JSON. Artifact saved at `cdn/finobligations_app_beta.json` (last-modified
2026-05-08 — the pipeline is still maintained).

## Update: where the MAIN binary loads its pack from (2026-08-24)

Resolved — **no CDN download for the pack at all**: the main binary ships its
SberArchive pack **inside `Assets.car` as a Data asset**:

```
assetutil --info Assets.car  →  AssetType: Data, Name: "products_responsive_release.fvr"
NSDataAsset(name: "products_responsive_release.fvr", bundle:)  →  1 416 bytes
```

(Main-binary bootstrap: `sub_112604768` →
`[LendupListenyouTransact createWithPackPassword:sendAnalytics:]` with the
**same build-global password** `tA06KRWEoouJQNapuTEKDZu4W…`, then the
completion block runs `initializeTextBundles` = `sub_1126048A8`.)

Structure of the extracted asset (artifact
`artifacts/main_products_responsive_release.fvr.bin`):

```
+0x00  32 B  random-looking (presumed IV[16]‖salt[8] + 8 B)
+0x20  u64   0x045F4AD4 = 73 353 940   ← decompressed size (matches open()'s UInt64)
+0x28  4 B   01 01 01 01              ← flags/version
+0x2C  …     high-entropy body
+0x588-8     low-entropy 8-byte tail
```

Same family as the 118-B extension manifest (`u64 size` at `+0x20`). Direct
AES-256-CBC with PBKDF2(password, salt-in-file) does **not** fit either file
(remainder not block-aligned / no printable plaintext across all header-offset
combinations) — the split-mode piece chain (`PNGMFileReader` /
`MultipleSource`, plus the Apple `compression_stream` layer) applies an
additional transform before/instead of the plain CBC path. Still open.

### Can packs hide in PNG assets? (user hypothesis — supported)

Yes — the framework explicitly supports it: pool strings include
`InAssetsAsImage`, `PNGLSB: error vImageBuffer_InitWithCGImage`,
`PNGMFileReader: file not opened`, `Was passed not png`,
`Can't be more than 11 in usable`, `tEXtDescription`, and
`Options.PNGLSBStub` on `UnarchiveContext`. I.e. an archive part can be a PNG
image asset in the same `Assets.car`, carrying payload in LSB pixels / tEXt.
This build's catalog carries only one Data asset (the .fvr) — the split part
(`turnout_…`, 1.18 MB) ships as a loose file in the push extension and is
presumably re-packed per module for the main app.
