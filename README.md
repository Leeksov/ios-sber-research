# SberBank iOS Anti-Fraud & RASP Research

Reverse engineering of the runtime-protection and anti-fraud stack in
**SberBank «Семейный бюджет» (FamilyBudget) v17.7.0, Internal Beta build 639**.

| | |
|---|---|
| Target | `FamilyBudget.app` (arm64, 414 MB, 1.4 M functions) |
| Version | 17.7.0 (639), bundle id `org.acc.help` |
| Provisioning | enterprise, *AISROK KAZAKHSTAN, TOO*, expires 2027 |
| Tooling | IDA Pro 9 + MCP, `otool`, fishhook runtime tracer (roothide) |
| Method | static RE → runtime verification on a jailbroken iPhone 15 Pro Max |

> Educational research on a locally obtained build. No bypass tooling is published.

## Executive summary

1. **RASP = telemetry-only.** All security checks (jailbreak, Frida, debugger)
   feed a numeric metric — **no local kill switch** (verified at runtime: zero
   `exit`/`abort` calls with a tweak loaded; enforcement is server-side).
2. **Jailbreak detection is a 6-bit bitmask** hidden behind innocent selector
   names (`ifFullScreenEnabled` = JB probe, `isCalendarEnabled` = sandbox-escape
   write test, `isFormatterInitialized:` = Frida port probe).
3. **Rootless jailbreaks are not detected** — `/var/jb` and friends appear
   nowhere; every probe is a rootful path. Confirmed empirically on roothide.
4. **Frida**: TCP probe of `127.0.0.1:27042` + dyld-image scan for the
   substring `frida`. **Anti-debug**: `sysctl(KERN_PROC) P_TRACED` disguised as
   `FPScreenInfoProvider`.
5. **108-metric device fingerprint** (full key table recovered) is HMAC-signed
   (`BZCrypto`, fallback key `TestKey`) and attached to ordinary API requests
   as a header.
6. **Encrypted "rpl" string pools** decrypted before `main()` — reversed both
   formulas, static decryptor included. Pools exposed a second layer:
   InjectionIII detection, dylib allow-list checks, `appCompromised` verdicts.
7. **SberArchive** module packs: AES-256-CBC, build-global plaintext password,
   PNG-LSB stego mode — fully traced at runtime; the main pack decrypts to a
   GRDB messenger database image.
8. **Analytics**: Yandex AppMetrica with two API keys — one of them
   (`e6b66be8…`) is the FraudMon reporter; payloads are
   protobuf → *padded* gzip → per-request AES.

## Findings

| # | File | Topic |
|---|---|---|
| 00 | [architecture](findings/00-architecture.md) | FP\* SDK component map, provider graph, `RSTFraudMonSDKInterface` bridge |
| 01 | [jailbreak-bitmask](findings/01-jailbreak-bitmask.md) | the 6-bit detection bitmask, full path lists, rootless gap |
| 02 | [frida-detection](findings/02-frida-detection.md) | sysctl P_TRACED, port 27042, dyld scan + runtime verification |
| 03 | [report-pipeline](findings/03-report-pipeline.md) | all 108 metric keys, 26 install-detection apps, HMAC signing |
| 04 | [obfuscation](findings/04-obfuscation.md) | lying selectors, CJK classes, word-salad names, Rust core |
| 05 | [not-rasp](findings/05-not-rasp.md) | anti-findings: bizone UI, AppMetrica JB check, Crashlytics |
| 06 | [transport](findings/06-transport.md) | fingerprint-as-header, runtime-decoded header names |
| 07 | [strings-pool](findings/07-strings-pool.md) | rpl pools: formulas, FilesBundle delivery chain |
| 08 | [bundle-extensions](findings/08-bundle-and-extensions.md) | provisioning, CallDirectory/Bi.Zone, encrypted push-UI packs |
| 09 | [sberarchive-crypto](findings/09-sberarchive-crypto.md) | AES/PBKDF params, hardcoded password, CDN check |
| 10 | [pack-format](findings/10-pack-format.md) | container header, runtime crack, GRDB payload, Firebase crash bug |
| 11 | [analytics-content](findings/11-analytics-content.md) | endpoints, wire format, decoded event payloads |

Address map for every function/selector: [`ida/address-map.md`](ida/address-map.md).

## Decrypted string pools — [`decrypted/`](decrypted/)

| File | Source | Formula |
|---|---|---|
| `main_binary_pool1.txt` | main binary, 23 527 B | `b[i]-i-((((i>>2)*0x20820821)>>33)&0xFC)-0x23` |
| `push_extension_pool1.txt` | push ext, 8 182 B | `b[i]+19*(i//19)-i-0x52` |
| `calldir_FilesBundle_content_s.txt` | FilesBundle (plaintext) | — |

## Scripts — [`scripts/`](scripts/)

- `decrypt_rpl_pool.py` — static decryptor for both rpl pool variants
- `pack_toolkit.py` — pack header parser + framing prober
- `objc_dump_extract.sh` — offline ObjC metadata dump for huge binaries

## Artifacts — [`artifacts/`](artifacts/)

Pack manifests (`.fvr`), decrypted 64-KB pack head (`T-DB` GRDB schema),
runtime crypto/RASP logs (gzipped), decoded FraudMon event, endpoint summary.

## Methodology

1. Targeted string regex + xref chasing in IDA (no blind search on 1.4 M funcs)
2. Offline `otool -oV` ObjC dump (5.4 M lines) for class/protocol triage
3. Import-xref sweep (`sysctl`, `_dyld_*`, `task_*`, `dlopen`) to enumerate checks
4. Runtime verification: fishhook dylib on a roothide device tracing
   CommonCrypto + RASP primitives + network

## Legal / ethics

Analysis of a locally obtained internal-beta build for research purposes.
No complete bypass tooling or working credentials are published.
