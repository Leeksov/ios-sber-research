# 01 — The jailbreak/Frida bitmask behind misleading selectors

## Discovery

`-[FPDeviceProvider ifFullScreenEnabled]` (`0x1077b2130`) sounds like a UI setting.
It is actually a **jailbreak file-system probe**: sequential `fopen(path, "r")` over
~24 well-known jailbreak artifacts, returning `true` if any exists.

Its only caller is `-[FPDeviceProvider ifAdvertiserIdEnabled]` (`0x1077b15a0`),
which — despite the name — is the **security-check aggregator** that packs six
boolean checks into one integer metric:

```c
// -[FPDeviceProvider ifAdvertiserIdEnabled]  @ 0x1077b15a0
v3  = isTimeZoneEnabled              ? 1  : 0;   // bit 0
v3 |= isCalendarEnabled              ? 2  : 0;   // bit 1
v3 |= ifFullScreenEnabled            ? 4  : 0;   // bit 2
v3 |= isMainBundleAccessible         ? 8  : 0;   // bit 3
v3 += isFormatterInitialized:27042   ? 16 : 0;   // bit 4
v3 += isDefaultsAccessible           ? 32 : 0;   // bit 5
return [NSNumber numberWithInteger:v3];
```

**A set bit means "threat signal present"** (verified per check below). The result is
one numeric metric in the fingerprint report — nothing kills the app locally.

## The six checks, decoded

| Bit | Selector (lying name) | Real meaning | Impl |
|---|---|---|---|
| 0 | `isTimeZoneEnabled` | `[[UIApplication sharedApplication] canOpenURL:[NSURL URLWithString:@"cydia://"]]` — Cydia URL scheme registered | `0x1077b1ef8` |
| 1 | `isCalendarEnabled` | **Sandbox-escape write test**: `[@"Jailbreak Test." writeToFile:@"/private/jailbreak.txt" …]`; success (error == nil) ⇒ outside sandbox | `0x1077b20a8` |
| 2 | `ifFullScreenEnabled` | `fopen()` existence probe over ~24 jailbreak paths | `0x1077b2130` |
| 3 | `isMainBundleAccessible` | `NSFileManager fileExistsAtPath:` over 11 `/Applications/*.app` jailbreak packages | `0x1077b2330` |
| 4 | `isFormatterInitialized:` | `connect()` to `127.0.0.1:27042` — **frida-server default port** (see 02) | `0x1077b24ec` |
| 5 | `isDefaultsAccessible` | `_dyld_image_count()` / `_dyld_get_image_name()` scan for `"frida"` substring (see 02) | `0x1077b25b0` |

### Bit 2 — the full fopen probe list (`ifFullScreenEnabled`)

```
/bin/bash
/usr/libexec/cydia/firmware.sh
/Library/MobileSubstrate/MobileSubstrate.dylib
/usr/sbin/sshd
/etc/apt
/private/var/lib/apt/                       (and /private/var/lib/apt)
cydia://package/com.example.package         (as a path — effectively always fails)
/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist
/Library/MobileSubstrate/DynamicLibraries/Veency.plist
/private/var/mobile/Library/SBSettings/Themes
/private/var/stash
/private/var/tmp/cydia.log
/System/Library/LaunchDaemons/com.ikey.bbot.plist
/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist
/etc/apt/sources.list.d/electra.list
/etc/apt/sources.list.d/sileo.sources
/etc/apt/undecimus/undecimus.list
/jb/jailbreakd.plist
/jb/libjailbreak.dylib
/usr/lib/TweakInject
/var/checkra1n.dmg
```

String cluster: `0x11493ac95–0x11493af85` (+ `/Applications/Cydia.app` at
`0x114bb0ef3`).

### Bit 3 — the /Applications probe list (`isMainBundleAccessible`)

```
/Applications/blackra1n.app
/Applications/FakeCarrier.app
/Applications/Icy.app
/Applications/IntelliScreen.app
/Applications/MxTube.app
/Applications/RockApp.app
/Applications/SBSettings.app
/Applications/WinterBoard.app
/Applications/HideJB.app
/Applications/Sileo.app
/Applications/Snoop-itConfig.app
```

## Rootless jailbreaks are NOT covered

Verified by raw `grep` over the binary **and** regex over all IDA strings
(0 occurrences each):

```
/var/jb          roothide        jbroot          Procursus
ellekit          libhooker       palera1n        /var/containers
```

The only rootless-adjacent paths in the probes are `/jb/jailbreakd.plist`,
`/jb/libjailbreak.dylib`, `/usr/lib/TweakInject`, `/var/checkra1n.dmg` —
all of which are **rootful** locations that do not exist on rootless
(Dopamine/palera1n-bootstrap) installs, where the jailbreak root is
`/var/jb/…`. Consequences on a rootless device:

- bit 2 (path probe) never fires, bit 3 (`/Applications/*.app`) never fires
  (rootless cannot write `/Applications`),
- bit 0/1 (scheme/sandbox) may still fire if the user installed Cydia/Sileo
  apps, but stock rootless + ellekit leaves bits 0–3 clean,
- bits 4–5 (Frida port probe, dyld image scan) are location-independent and
  still work on rootless — renaming the frida gadget dylib defeats bit 5,
  and bit 4 only probes the default port 27042.

Caveat: the decrypted string pool (07) revealed a **dylib allow-list check**
("Dylib Checks Failed Lib", `.dylibs`) in the startup "Checks" — that layer may
cover injected dylibs on rootless; its implementation was not fully traced
(Swift-side, runtime-only strings).

## Assessment

- Coverage is a **union of every jailbreak era** (2008 `blackra1n`/Icy → checkra1n →
  electra/sileo/undecimus → rootless `/jb/…` + `/usr/lib/TweakInject`). Solid list,
  but purely file-existence based — trivially visible to anyone who reads the binary.
- The misleading selector names are the actual obfuscation layer. `class-dump`-style
  triage would dismiss `ifAdvertiserIdEnabled` as ad-tracking noise.
- Packing six signals into one integer reduces report size but also means the
  backend cannot distinguish *which* probe fired per bit… it can (each bit), but the
  client never reports evidence, only booleans.
- No obfuscated/encrypted strings — every path is a plaintext `CFString`/cstring in
  `__cstring`/`__cfstring`, which is exactly how it was found.
