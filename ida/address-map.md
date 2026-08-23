# IDA address map — FamilyBudget 17.7.0 (build 639)

Base `0x100000000`. All addresses are file/vm in the analyzed `i64`.

## FP SDK core

| Address | Symbol | Note |
|---|---|---|
| `0x1077b07d8` | `-[FPDeviceProvider initWithStorage:cachingHelper:configuration:]` | |
| `0x1077b08c0` | `-[FPDeviceProvider getRSAApplicationKey]` | keychain + NSUserDefaults `RSA_APPKEY_NSUSERDEFAULTS_NAME` |
| `0x1077b0a68` | `-[FPDeviceProvider rdpDetection]` | `UIScreen.isCaptured` |
| `0x1077b0ac4` | `-[FPDeviceProvider getRdpDuration]` | capture-session duration |
| `0x1077b14cc` | `-[FPDeviceProvider getOSID]` | UUID → keychain `OSIDKeychainName` |
| `0x1077b15a0` | `-[FPDeviceProvider ifAdvertiserIdEnabled]` | **security bitmask aggregator** |
| `0x1077b1ef8` | `-[FPDeviceProvider isTimeZoneEnabled]` | bit 0 — `cydia://` scheme |
| `0x1077b20a8` | `-[FPDeviceProvider isCalendarEnabled]` | bit 1 — `/private/jailbreak.txt` write |
| `0x1077b2130` | `-[FPDeviceProvider ifFullScreenEnabled]` | bit 2 — 24-path fopen probe |
| `0x1077b2330` | `-[FPDeviceProvider isMainBundleAccessible]` | bit 3 — 11 `/Applications/*.app` |
| `0x1077b24ec` | `-[FPDeviceProvider isFormatterInitialized:]` | bit 4 — TCP `127.0.0.1:27042` (Frida) |
| `0x1077b25b0` | `-[FPDeviceProvider isDefaultsAccessible]` | bit 5 — dyld image `"frida"` scan |
| `0x1077b2858` | `-[FPDeviceProviderStorage initWithKeychainHepler:]` | |
| `0x1077b2954` | `-[FPDeviceProviderStorage OSID]` | keychain load |
| `0x1077b29ec` | `+[FPSDKFactory createWithConfiguration:]` | provider graph wiring |
| `0x1077a5834` | `-[FPReportProvider initWithMetricResolver:configuration:]` | |
| `0x1077a58d8` | `-[FPReportProvider reportWithMetrics:]` | |
| `0x1077a591c` | `-[FPReportProvider rawReportWithMetrics:]` | |
| `0x1077a5960` | `-[FPReportProvider report:]` | entry for report types 0–3 |
| `0x1077a59e0` | `-[FPReportProvider rawReport:]` | |
| `0x1077a5a60` | `-[FPReportProvider createSerializerReportWithMertics:]` | 107-case switch @ `0x1077a5bb8` |
| `0x1077a7610` | `-[FPReportProvider signData:]` | HMAC via `BZCrypto`, fallback `@"TestKey"` |
| `0x1077a82e4` | `-[FPReportMetrics initWithReport:configuration:]` | |
| `0x1077a8368` | `-[FPReportMetrics metrics]` | metric-ID lists per profile |
| `0x1077ae688` | `-[吾马艾杰艾娜诶比西吉屁JO比西吉屁 init]` | screenshot provider, `UIApplicationUserDidTakeScreenshotNotification` |

## FraudMon bridge

| Address | Symbol | Note |
|---|---|---|
| `0x10d3d7dac` | `sub_10D3D7DAC` | `WordsimprovingBellies.init` — builds `FPConfiguration` (caching 24 h, RSA appkey on, advertiserID off) → `FPSDKFactory` |
| `0x10d3d7e60` | `-[WordsimprovingBellies init]` | |
| `0x10d3d7eb8` | `sub_10D3D7EB8` | maps dataType 0–3 → `[provider report:N]` |
| `0x10d3d7fc4` | `-[WordsimprovingBellies sdkCollectedDataByTypeWithDataType:]` | protocol impl |

## Third-party (not RASP)

| Address | Symbol |
|---|---|
| `0x111dedeb8` | `+[YMM__YX_SSJailbreakCheck jailbroken]` (AppMetrica) |
| `0x111dedfdc` | `+[YMM__YX_SSJailbreakCheck cydiaCheck]` |

## Strings / selectors

| Address | Content |
|---|---|
| `0x11493ac95–0x11493af85` | jailbreak path string cluster (`cydia/firmware.sh` … `checkra1n.dmg`) |
| `0x114bb0ef3` | `/Applications/Cydia.app` |
| `0x1153a28e1` | selector `cydiaCheck` |
| `0x1153d6164` | selector `ifFullScreenEnabled` |
| `0x1153f1830` | selector `isDebuggerAttached` (YMM) |
| `0x115111d7d` | class name `吾马艾杰艾娜诶比西吉屁JO比西吉屁` |
| `0x1151c0520` | protocol name `RSTFraudMonSDKInterface` |
| `0x1128ea8c0` | `_objc_msgSend$ifFullScreenEnabled` stub (xref chain → bitmask aggregator) |

## Structural notes

- 1 417 322 functions, 3 833 477 strings, 63 segments; `__text` ≈ 296 MB.
- No `Frameworks/` directory — all SDKs statically linked.
- ObjC metadata dump: `otool -oV FamilyBudget` → 5.4 M lines (see `scripts/`).
