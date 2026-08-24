# SberPackDump — fishhook tweak (runtime crypto tracer)

Closes the last gap of `findings/10-pack-format.md`: the element framing of the
SberArchive packs. Instead of reversing the reader chain instruction-by-instruction,
this dylib interposes the CommonCrypto calls the unpacker makes and dumps every
key, IV, and full plaintext/ciphertext stream to disk.

## What it captures

| Hook | Dumped |
|---|---|
| `CCKeyDerivationPBKDF` | password, salt, rounds, derived AES key |
| `CCCryptorCreate` | op/alg/options, full key, IV, cryptor handle |
| `CCCryptorUpdate` | full input & output streams per cryptor (`cryptor-<ptr>-enc.bin` / `-dec.bin`) |
| `CCCryptorFinal` | tail block |
| `CCCrypt` (one-shot) | key/IV/heads |

The `-dec.bin` files are the **decrypted SberArchive element stream** — the
format layer we could not reach statically (`[u32 len][u8 type]` records, parts
info with per-part `aesIV`/`aesKeySalt`, file contents). With one run you get:
the exact framing, every per-element key, and the unpacked module payload.

## Build (Theos, rootless — Dopamine/palera1n)

```bash
cd tweak
export THEOS=~/theos            # npm i -g theos or git clone theos/theos
make package FINALPACKAGE=1     # produces packages/*.deb
```

Install (rootless): `sudo /var/jb/bin/tpkg -i packages/sberpackdump_*.deb`
or your installer app. The filter plist injects into the main app **and** the
three extensions that run the unpacker.

## Where the output lands

- Preferred: shared app-group container `group.org.acc.help/sberpackdump/`
  (both the app and extensions are entitled to it)
- Fallback: process tmp dir (`NSTemporaryDirectory()/sberpackdump/`)

Pull from device:

```bash
# app-group container (rootless):
sudo find /var/mobile/Containers/Shared/AppGroup -name sberpackdump -maxdepth 3
# or via Filza / scp the whole folder
```

## Triggering the unpack

The packs are unpacked at process start (`+load`/`prepareContentExtension`
→ `prepare()`), so simply launching the app (or receiving a rich push for the
extensions) fires the hooks. `log.txt` lines look like:

```
2026-08-24 … CCKeyDerivationPBKDF alg=2 prf=1 rounds=10000 pwd(48)=tA06KRWE… salt=9f4c8db1c27233b7 key=<32B> status=0
2026-08-24 … CCCryptorCreate op=1 alg=0 opts=1 key(32)=… iv=… → ref=0x… status=0
2026-08-24 … CCCryptorUpdate ref=0x… in=48B out=48B head_out=…
```

Map the dumped streams back onto `artifacts/*.bin` offsets (the `-enc.bin`
prefixes are the exact bytes passed to `CCCryptorUpdate`, so byte-aligning
them against the pack files reveals the framing offsets we were missing).

## Detection notes (honest)

- The FP SDK's local checks scan loaded image names for `"frida"` only
  (`findings/02`) — this dylib doesn't match, no renaming games needed.
- A separate startup dylib check exists ("Dylib Checks Failed Lib",
  `findings/07`) — it is **telemetry-only** (no local kill switch was found),
  so the dump completes regardless; the run will simply be visible in the
  fraud telemetry. Use a test account.
