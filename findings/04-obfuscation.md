# 04 — Obfuscation inventory

## 1. Lying selector names (the main trick)

Every security-relevant selector in `FPDeviceProvider` is named after an innocent
device attribute:

| Selector | What an analyst expects | What it actually is |
|---|---|---|
| `ifAdvertiserIdEnabled` | IDFA/ATT status | **aggregated security bitmask (6 bits)** |
| `ifFullScreenEnabled` | display mode | jailbreak path probe (`fopen` × 24) |
| `isCalendarEnabled` | event-kit permission | `/private/jailbreak.txt` sandbox-escape write |
| `isTimeZoneEnabled` | timezone setting | `cydia://` URL-scheme check |
| `isMainBundleAccessible` | bundle sanity | `/Applications/*` jailbreak app check |
| `isFormatterInitialized:` | `NSDateFormatter` warm-up | TCP probe of `127.0.0.1:27042` (Frida) |
| `isDefaultsAccessible` | NSUserDefaults check | dyld image scan for `"frida"` |
| `rdpDetection` | — (honest!) | `UIScreen.isCaptured` |

The pattern: **the more dangerous the check, the more boring the name.**

## 2. CJK identifiers

The screenshot-detection provider class and its protocol use Chinese-pinyin-style
identifier spam:

- class `吾马艾杰艾娜诶比西吉屁JO比西吉屁` (`0x115111d7d`), protocol
  `屁儿哦吾马艾杰艾ST艾杰艾艾艾` (`0x115111dad`)
- selectors like `ST娜T娜诶艾娜诶艾艾`, `set娜马开艾比ST娜T娜诶艾娜诶艾艾:`

These survive class-dump but are untypeable/unsearchable — pure analyst friction.

## 3. Word-salad Swift class names

Thousands of classes named like `AdiiyourAspirations8`, `IgieYahoos…Funhow`,
`Run2Ecea…Switches`, `Picturesmake…`, plus mangled Swift `_TtC…` equivalents
(e.g. `_TtC10Ibhdhow_Uh27AdiiyourAspirations8Stick38`). Module names are randomized
too (`Ibhdhow_Uh`, `Out23Desserts`, `Contracting_Uh`). This is automated
identifier-mangling applied to the whole app.

## 4. Rust core

All `FP*` methods carry the `__rust` calling convention — the fingerprint core is
Rust compiled with an ObjC shim. Not obfuscation per se, but it raises the RE
floor (no libc-symbol crutch, non-ObjC object lifetimes).

## 5. What they did NOT do

- **No string encryption**: all jailbreak paths, `"frida"`, `"TestKey"`, `127.0.0.1`
  are plaintext — a single regex over strings locates the cluster.
- **No control-flow flattening / OLLVM** in the FP SDK (functions decompile cleanly).
- **No anti-hook**: no `method_setImplementation` introspection, no fishhook
  detection, no `dyld` env-var checks (`DYLD_INSERT_LIBRARIES` untested).
- **No anti-class-dump**: metadata is fully intact, which is what made the
  `otool -oV` enumeration possible.
