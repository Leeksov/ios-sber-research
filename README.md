# SberBank iOS Anti-Fraud / RASP Research — «Семейный бюджет» (FamilyBudget) 17.7.0

Reverse-engineering research of the runtime protection stack (RASP/anti-fraud) in
**SberBank "Family Budget" iOS app, v17.7.0 (Internal Beta, build 639)**.

| | |
|---|---|
| Binary | `FamilyBudget.app/FamilyBudget` (arm64, ~414 MB) |
| Version | `CFBundleShortVersionString` = 17.7.0, `CFBundleVersion` = 639 |
| Bundle ID | `org.acc.help` (deliberately non-descriptive — internal beta distribution) |
| SHA-256 | `07795e9435e9300923521d40680ee5da1f770837c038f45be0565afb0694dbbe` |
| Tooling | IDA Pro 9 + ida-multi-mcp, `otool -oV` |

> Educational research. No bypass tooling is shipped in this repo.

## TL;DR

The app embeds an in-house **device-fingerprinting / fraud-monitoring SDK** (the `FP*`
ObjC class family, Rust core) wired into the app through an obfuscated Swift bridge
implementing the `RSTFraudMonSDKInterface` protocol (SberTech "FraudMon"). Key facts:

1. **Jailbreak detection is a 6-bit bitmask** hidden behind a chain of misleadingly
   named selectors (`ifAdvertiserIdEnabled` → see
   [findings/01-jailbreak-bitmask.md](findings/01-jailbreak-bitmask.md)).
   **Rootless jailbreaks (Dopamine/palera1n, `/var/jb`) are NOT detected** — zero
   occurrences of rootless markers anywhere in the binary.
2. **Frida is detected twice**: a TCP `connect()` to `127.0.0.1:27042` (frida-server
   default port) and a `_dyld_image_count()`/`_dyld_get_image_name()` scan for the
   substring `"frida"` in loaded images. Anti-debug = `sysctl(KERN_PROC_PID)`
   `P_TRACED` check disguised as `FPScreenInfoProvider` (metric `Debugger`).
3. The security checks are **telemetry-only**: results are packed into numeric
   metrics (full 108-key table recovered — including 26 remote-control/messenger
   app-install detectors and an `Emulator` stub), JSON-serialized, **HMAC-signed**
   with a key from SDK configuration (fallback constant `"TestKey"`) via `BZCrypto`
   (Bi.Zone) and attached **as an HTTP header to the app's own requests** (header
   name runtime-decoded). No local kill-switch was observed — enforcement is
   server-side.
4. **Encrypted "rpl" string pools** decrypted before `main()` in an ObjC `+load` —
   fully reversed + working static decryptor (`scripts/decrypt_rpl_pool.py`).
   Decryption exposed a **second protection layer**: InjectionIII detection,
   dylib allow-list checks ("Dylib Checks Failed Lib"), `appCompromised` verdicts,
   and the **SberArchive** module pipeline (AES + PNG-LSB steganography via CDN).
5. **Bundle** (`findings/08`): enterprise provisioning under
   *AISROK KAZAKHSTAN, TOO* (`ProvisionsAllDevices`, expires 2027); the
   CallDirectory extension carries a second, unstripped **Bi.Zone** SDK that
   downloads fraud-call block verdicts.
6. Massive **name obfuscation**: security selectors carry deliberately innocent
   names; bridge classes use CJK identifiers (`吾马艾杰艾娜诶比西吉屁JO比西吉屁`)
   and word-salad Swift names (`WordsimprovingBellies`, …). FP core is
   **Rust** (`__rust` calling convention).

## Repository layout

```
findings/
  00-architecture.md          — FP* SDK component map & data flow
  01-jailbreak-bitmask.md     — the 6-bit detection bitmask, full path lists, rootless gap
  02-frida-detection.md       — sysctl P_TRACED anti-debug + port 27042 + dyld scan
  03-report-pipeline.md       — report types 0–3, full 108-metric table, HMAC signing
  04-obfuscation.md           — naming tricks, CJK classes, Rust core
  05-not-rasp.md              — things that look like protection but aren't
  06-transport.md             — fingerprint-as-header, runtime-decoded header name
  07-strings-pool.md          — "rpl" encrypted string pools + static decryptor
  08-bundle-and-extensions.md — provisioning, CallDirectory/Bi.Zone, resource packs
  09-sberarchive-crypto.md    — AES-256-CBC + PBKDF2(10k), hardcoded pack password
ida/
  address-map.md              — every interesting function/selector with addresses
scripts/
  objc_dump_extract.sh        — offline ObjC metadata dump helpers (otool-based)
  decrypt_rpl_pool.py         — working static decryptor for the rpl string pools
```

## Methodology

The binary has **1.4 M functions / 3.8 M strings**, so blind search is useless. What
worked:

1. **Targeted string regex** in IDA for classic jailbreak markers
   (`cydia|substrate|electra|checkra1n|sileo|undecimus…`) — hits a dense string
   cluster at `0x11493ac95–0x11493af85`.
2. **Xrefs from the strings** → lands directly in
   `-[FPDeviceProvider ifFullScreenEnabled]` (`0x1077b2130`) and
   `+[YMM__YX_SSJailbreakCheck jailbroken]`.
3. **Offline `otool -oV` dump** of all ObjC metadata (5.4 M lines) — grep for
   `FP*`, `RST*`, protocol conformances. This finds the `RSTFraudMonSDKInterface`
   bridge without stressing IDA.
4. **Selector-stub xref chasing** for `ifFullScreenEnabled` → reveals the caller is
   `ifAdvertiserIdEnabled`, i.e. the bitmask aggregator.

## Findings index

| Finding | Severity/Interest | File |
|---|---|---|
| 6-bit jailbreak/Frida bitmask behind misleading selectors | ★ core | [01](findings/01-jailbreak-bitmask.md) |
| Frida detection (port probe + dyld scan) | ★ core | [02](findings/02-frida-detection.md) |
| HMAC-signed telemetry pipeline, `BZCrypto`, `"TestKey"` fallback | ★ core | [03](findings/03-report-pipeline.md) |
| Device fingerprint surface (OSID, RSA appkey, fonts, installed apps, screen capture) | ◐ | [00](findings/00-architecture.md) |
| Obfuscation inventory | ◐ | [04](findings/04-obfuscation.md) |
| Anti-findings (what is NOT the RASP) | context | [05](findings/05-not-rasp.md) |
| rpl string pools + static decryptor | ★ | [07](findings/07-strings-pool.md) |
| SberArchive crypto, hardcoded pack password | ★ | [09](findings/09-sberarchive-crypto.md) |

## Legal / ethics

Analysis performed on a locally obtained internal-beta build for research purposes.
No complete bypass tooling, credentials, or backend endpoints are published.
