# 10 — SberArchive container format: what is fully known

Status after a full reversing pass (static, no device). Everything up to the
final element framing is **confirmed**; the last mile is marked OPEN.

## Confirmed format (per stream = manifest ‖ pieces via `MultipleSourceReader`)

```
Archive stream (little-endian):
  +0x00  32 B   SHA-256 hash        (readData(SHA256Digest.byteCount))
  +0x20  u64    decompressed size   (0x15E9B5 / 73 353 940 observed)
  +0x28  u32    build timestamp     (0x6A8596AE = 2026-08-19 11:43 UTC — verified
                                     against file mtimes; both push packs differ
                                     by exactly 5 s = same build session)
  +0x2C  u32    flags               (0x01000550 push / 0x01010101 main)
  +0x30  …       element stream — OPEN (see below)
```

Evidence: `UnarchiveContext.open()` (ext `0x101adc770`) → helper reads
`Data(count: SHA256Digest.byteCount)` (`sub_1017EDA24` + `sub_101ACF630` =
`SHA256Digest.byteCount`), then generic `read(UInt64)`, `read(UInt32)` — exactly
32+8+4 = 44 bytes matching the observed fields. `update()` (`0x101adda24`) then
reads a **24-byte key** (`read` into `v40[24]`, copied by `sub_10182615C`),
constructs a **`SberArchive.DecryptingReader`** over the remaining stream, and
reads element records through it (`read(UInt32)` = length, `read(UInt8)` =
type — `sub_101AD6F4C(4)` / `sub_101AD6F4C(1)`).

## Confirmed crypto stack

```c
key      = PBKDF2-HMAC-SHA256(password, salt[8], 10000, 32)
cryptor  = CCCryptorCreate(op, AES, CBC|PKCS7, key, 32, iv[16])
// per element: 24-byte clear header IV[16] ‖ salt[8] ("archive key"),
// validated: key len == 32, iv len == 16 (else AES256.Error)
password = packPassword — build-global, plaintext in both binaries:
           "tA06KRWEoouJQNapuTEKDZu4WGrXFc7VS5rtQttN07tuX"
           (push ext PCEHelper + main sub_112604768 / LendupListenyouTransact)
```

Reader stack (all confirmed classes):
`FileSourceReader` (loose file) / `DataObjectReader` (Assets.car Data asset) →
`MultipleSourceReader` (concatenation) → `DecryptingReader` (streaming CBC) →
optional `PNGImageLSBSourceReader` / `PNGMetadataSourceReader` (stego mode,
`Options.PNGLSBStub`, `InAssetsAsImage`), `MMapArena` scratch allocator.

Delivery sources confirmed on disk:

| Pack | Manifest | Payload | Where |
|---|---|---|---|
| main app | `products_responsive_release.fvr` (1 416 B) | inside Assets.car Data asset (extracted: `artifacts/main_products_responsive_release.fvr.bin`) | `NSDataAsset` |
| push ext ×2 | `.fvr` (118 B) each | `turnout_urinogenous_plastin` (1.18 / 1.29 MB) loose files | bundle |
| call-dir | none (FilesBundle ships plaintext) | — | bundle |

Cross-pack observation: the two extension manifests are **byte-identical from
`+0x2C` to EOF** (except the timestamp byte) — the element-stream prefix is a
shared, build-constant block (consistent with one shared element key / template).

## OPEN: the element framing

Every "obvious" framing was exhaustively tested and ruled out (see
`scripts/pack_toolkit.py`):

- `[24B key][CBC ct]` at every offset in all three files, both CCCryptor
  directions, salt/IV both orders, both candidate passwords (pack password,
  header SHA-256) — plaintext is never structured (`u32 len` + `u8 type`
  invariant) nor printable.
- Block-alignment analysis: no contiguous `[key][ct-to-EOF]` placement exists
  for the 118-B manifest or the 1.18-MB piece ⇒ elements are individually
  framed `[24B key][ct(16k)]…` with lengths taken from the (still undecoded)
  element stream, and/or the plaintext is compressed
  (`compression_stream` — zlib/lzfse/lzma probed, negative on raw bytes).
- Conclusion: one more layer exists between the DecryptingReader and the bytes
  on disk — most likely the first decrypted block contains the element table
  (BluePill `UpTheySplitGoing` parts-info with per-part `aesIV`/`aesKeySalt`
  fields) and its framing is only reachable by (a) disassembling
  `DecryptingReader.read` + `DataObjectReader.read` vtable methods to
  instruction level, or (b) one dynamic trace on a jailbroken device
  (hook `CCCryptorCreate`/`CCCryptorUpdate`, dump key+iv per call — the
  password is already known, so this yields plaintext immediately).

## Security assessment (final)

- Build-global plaintext password ⇒ the entire protection collapses on
  `strings`; PBKDF2×10 000 adds nothing once the password is known.
- The container's real defense-in-depth turned out to be **format obscurity**
  (split pieces, seeded names, multiple reader layers) rather than cryptography.
- PNG-LSB mode exists (`Options.PNGLSBStub`) — future builds may move packs
  into image assets; detection: catalog Data assets + `Was passed not png`
  log strings.
