# 06 — Transport: fingerprint-as-header + runtime string decoding

## How the report leaves the device

There is **no dedicated fingerprint endpoint** in the binary (no
`/fingerprint`, `fraudmon`, `efpid` strings — verified by regex over all 3.8 M
strings and raw `grep` over the file). Instead, the report piggybacks on the
super-app's normal API traffic:

```
+[ThemalsoFgffhow mobileSDKCollectedInfo]      0x1126c53b0
    └─ [[ThemalsoFgffhow sharedInstance] AccfiAebM2T]     // <RSTFraudMonSDKInterface>
         sdkCollectedDataByTypeWithDataType: 3             // ← full report profile
    └─ returns JSON string
```

Callers of `sdkCollectedDataByTypeWithDataType:`:

| Caller | Addr | Note |
|---|---|---|
| `+[ThemalsoFgffhow mobileSDKCollectedInfo]` | `0x1126c53b0` | singleton manager, **type 3** |
| `+[_TtC7Airport10Magicthere mobileSDKCollectedInfo]` | `0x110d2d010` | second module, same pattern |
| `-[Service3AebAfiffwhat sdkCollectedDataByTypeWithDataType:]` | `0x1126dbae4` | forwarding wrapper |
| `sub_10F1DC660` (Swift) | `0x10f1dc660` | builds `URLRequest` |

`sub_10F1DC660` constructs a `Foundation.URLRequest` and attaches the collected
data with:

```swift
request.addValue(_:forHTTPHeaderField:)   // 0x10f1dc870
```

i.e. **the fingerprint JSON (or its digest) rides as an HTTP header on the app's
own requests**, through the app `sessionManager` — one more reason there is no
separate telemetry URL to block.

## The header name is runtime-decoded

The header-field name is not a constant: it is read from `xmmword_118695070`
(`__common`, BSS), initialized lazily by `sub_10F20FA3C` (`0x10f20fa3c`):

```c
if (qword_118589510 == 1)                      // decoded-once flag
    String(bytes: buffer, encoding: .utf8)     // from encoded buffer
else
    String(cString: off_118589518)
→ stored to xmmword_118695070
```

`qword_118589510` is a **shared lazy string-decoder cache** used by dozens of
accessor functions across the app (`sub_1005C092C`, `sub_1008CA…`, `sub_1008CD…`,
…) — an app-wide scheme where sensitive literals (header names, likely endpoints)
are stored obfuscated/encoded and decrypted on first use. Extracting the exact
header name statically requires emulating that decoder; documented as an open
item.

(Trap for the analyst: `x-tam-elango`, `X-TAM-SHREE` etc. found near other header
strings are **IANA charset aliases for Tamil encodings** (next to `HZ-GB-2312`,
`X-KDDI-Shift_JIS`) — not custom headers.)

## Response model (unchanged from 03)

No local enforcement in any inspected path — the fingerprint is advisory
telemetry for server-side risk scoring; the app-side feature flag is
`isSendParamsToFraudMonEnabled`.
