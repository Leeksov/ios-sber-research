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
2. **Frida is detected twice**: a TCP `connect()` to `127.0.0.1:27042` (frida-server
   default port) and a `_dyld_image_count()`/`_dyld_get_image_name()` scan for the
   substring `"frida"` in loaded images.
3. The security checks are **telemetry-only**: results are packed into a numeric
   metric, JSON-serialized (107-case metric dispatch), **HMAC-signed** with a key from
   SDK configuration (fallback constant `"TestKey"`) via `BZCrypto` (Bi.Zone crypto
   wrapper) and shipped to the fraud-monitoring backend. No local kill-switch /
   app-exit was observed in the inspected path — enforcement is server-side risk
   scoring.
4. Massive **name obfuscation**: security-relevant selectors carry deliberately
   innocent names (`ifFullScreenEnabled` = jailbreak check, `isCalendarEnabled` =
   sandbox-escape write test, `isFormatterInitialized:` = port probe); bridge classes
   use CJK identifiers (`吾马艾杰艾娜诶比西吉屁JO比西吉屁`) and word-salad Swift
   names (`WordsimprovingBellies`, `AdiiyourAspirations8`, …).
5. The SDK core is compiled from **Rust** (IDA `__rust` calling convention on every
   `FP*` method).

## Repository layout

```
findings/
  00-architecture.md          — FP* SDK component map & data flow
  01-jailbreak-bitmask.md     — the 6-bit detection bitmask, full path lists
  02-frida-detection.md       — port 27042 probe + dyld image scan
  03-report-pipeline.md       — report types 0–3, 107-metric switch, HMAC signing
  04-obfuscation.md           — naming tricks, CJK classes, Rust core
  05-not-rasp.md              — things that look like protection but aren't
                                (bizoneCyberSecurity, YMM jailbreak check, …)
ida/
  address-map.md              — every interesting function/selector with addresses
scripts/
  objc_dump_extract.sh        — offline ObjC metadata dump helpers (otool-based)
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

## Legal / ethics

Analysis performed on a locally obtained internal-beta build for research purposes.
No complete bypass tooling, credentials, or backend endpoints are published.
