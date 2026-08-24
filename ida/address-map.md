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

## Round 2 additions (full pass)

| Address | Symbol | Note |
|---|---|---|
| `0x1077a4768` | `-[FPMetricResolver resolveMetric:]` | metric-ID → provider dispatch |
| `0x11658D7D8` | `off_11658D7D8` | **metric key table** (108 CFStrings) |
| `0x11658DCA0` | `off_11658DCA0` | URL-scheme table for 26 install-detection apps |
| `0x1077b0650` | `-[FPFindApp isAppInstalled:]` | `canOpenURL:` probing |
| `0x1077aaf68` | `-[FPInstalledAppsProvider getAppHourseInstallTime:]` | install-date caching |
| `0x1077b2f44` | `-[FPScreenInfoProvider isScreenLaunched]` | **sysctl P_TRACED anti-debug** (metric 93 `Debugger`) |
| `0x1077b2f04` | `-[FPScreenInfoProvider screenInfo]` | debugger bitmask (bit1 = P_TRACED) |
| `0x1077b186c` | `-[FPDeviceProvider isMainFontUsed]` | metric 12 `Emulator` — iOS stub, always 0 |
| `0x1126c53b0` | `+[ThemalsoFgffhow mobileSDKCollectedInfo]` | full report (type 3) |
| `0x10f1dc660` | `sub_10F1DC660` | URLRequest + addValue(forHTTPHeaderField:) |
| `0x10f20fa3c` | `sub_10F20FA3C` | lazy rpl-string accessor for header name |
| `0x10000400c` | `+[Loops29Setbacksits load]` | **rpl pool #1 decryptor** (23527 B) |
| `0x100004434` | `start` | pulls UIApplicationMain class names from pool |
| `0x11857BF78` | `unk_11857BF78` | encrypted pool #1 (__data, file-backed) |
| `0x113BBC248` | `unk_113BBC248` | pool #1 offsets table (u32 pairs) |
| `0x118589510` | rpl state #2 | pool from mmap'd bundle resource (`sub_1126048A8`) |
| `0x114c28729` | `"rpl: Strings not inited"` | rpl marker string |

Extension (`PlugIns/CallDirectoryExtension.appex/CallDirectoryExtension`,
base `0x100000000`): `ConstantBZHeader` @ `0x101d561f8` → headers
`App-Version, Os-Version, Device-Version, App-Id`; `BZCallerID_blockVerdicts`;
`PNTExtensionsResourcesPreparer createWith:packPassword:`.
