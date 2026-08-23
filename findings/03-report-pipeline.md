# 03 — Report pipeline: metric dispatch, JSON serialization, HMAC signing

## Call chain

```
sdkCollectedDataByTypeWithDataType: N        WordsimprovingBellies  0x10d3d7fc4
  └─ sub_10D3D7EB8: maps N ∈ {0,1,2,3} (default→0) to [provider report:N]
       └─ -[FPReportProvider report:]        0x1077a5960
            ├─ -[FPReportMetrics initWithReport:configuration:]  0x1077a82e4
            │     └─ -[FPReportMetrics metrics]  0x1077a8368    (metric-ID list per report type)
            └─ -[FPReportProvider reportWithMetrics:]  0x1077a58d8
                  └─ -[FPReportProvider createSerializerReportWithMertics:]  0x1077a5a60
                        └─ FPJSONReportSerializer serialize
```

- **Four report profiles** (types 0–3): the bridge maps out-of-range types to 0.
  Type is selected by the app side; each profile enables a different subset of the
  metric list.
- `-[FPReportMetrics metrics]` (`0x1077a8368`) is a ~10 KB function building arrays
  of `NSNumber` metric IDs per profile.
- `createSerializerReportWithMertics:` contains a **107-case switch** (jump table at
  `0x1077a5bb8`, cases 0–106, default for 6–8) mapping each metric ID to a resolver
  call — this is the complete fingerprint surface enumeration.

## Signing

`-[FPReportProvider signData:]` (`0x1077a7610`):

```objc
NSString *canonical = [FPFormatter alphabeticallySortedStringFromDictionary:dict];
NSString *key = [configuration keyForHMACHash];          // from FPConfiguration
if (key == nil) key = @"TestKey";                        // ← hardcoded fallback
return [BZCrypto hmacFromString:canonical withKey:key];  // HMAC, BZ = Bi.Zone
```

- Canonicalization: dictionary flattened into an **alphabetically sorted string**,
  then HMAC'd. Prevents field-reordering tampering of the report payload.
- `BZCrypto` is a Bi.Zone (Sber's cybersecurity subsidiary) crypto utility class.
- **`@"TestKey"` fallback**: if the configuration carries no HMAC key, a static,
  binary-embedded key is used — fully predictable signature material (handy for
  identifying debug builds; also the one spot where a forged report would be
  trivially signable if a server accepts the fallback).

## Response / enforcement model

Observed behavior in the inspected path: **collect → serialize → sign → hand back to
the app layer** (`sdkCollectedDataByTypeWithDataType:` returns the JSON string to the
caller, the obfuscated fraudMon manager sends it via its own `sessionManager`).
No local denial (exit/abort/alert) was found in the FP SDK. The kill decision is
server-side (fraud-monitoring backend risk scoring), consistent with the
`isSendParamsToFraudMonEnabled` app-side feature flag.

## Other report-related selectors on FPReportProvider

| Selector | Addr | Role |
|---|---|---|
| `initWithMetricResolver:configuration:` | `0x1077a5834` | wiring, `signData` reset |
| `reportWithMetrics:` | `0x1077a58d8` | serialize |
| `rawReport:` / `rawReportWithMetrics:` | `0x1077a59e0` / `0x1077a591c` | unsigned variant (`getListOfMetrics`) |
| `createSerializerReportWithMertics:` | `0x1077a5a60` | 107-case metric dispatch (note SDK's own typo "Mertics") |
| `signData:` | `0x1077a7610` | HMAC via `BZCrypto` |
