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

## The full metric table (108 keys, dumped from `off_11658D7D8`)

`-[FPJSONReportSerializer insertMetric:value:]` (`0x1077b3ddc`) indexes the global
key table `off_11658D7D8[metricID]` — CFString pointers, dumped statically:

| ID | JSON key | Source (resolver) |
|---|---|---|
| 0 | DeviceName | deviceProvider |
| 1 | HardwareID | `getHardwareId` |
| 2 | DeviceModel | `getDeviceModel` |
| 3 | TimeZoneDSTOffset | `getTimeZoneDSTOffset` |
| 4 | MNC / 5 MCC | cellularInfoProvider |
| 6–8 | *(reserved/unused)* | — |
| 9 / 10 | LocalIPv4 / LocalIPv6 | networkInfoProvider |
| 11 | DeviceSystemVersion | `getOSVersion` |
| 12 | **Emulator** | `isMainFontUsed` — **stub, always 0 on iOS** |
| 13 | MultitaskingSupported | `isMultitaskingSupported` |
| 14 | TIMESTAMP | `getTimestamp` |
| 15 / 16 | DeviceSystemName / ScreenSize | deviceProvider |
| 17 | Languages | `getLanguages` |
| 18 | **Compromised** | `ifAdvertiserIdEnabled` — **the 6-bit security bitmask (01)** |
| 19 | OS_ID | `getOSID` (keychain UUID) |
| 20 / 21 | AppKey / AdvertiserId | `getAppKey` / `getAdvId` |
| 22–25 | AgentBrand, AgentSignalStrengthCellular, AgentBootTime, AgentAppInfo | device/cellular |
| 26 | DnsIP | `getDNSAddressesString` |
| 27 / 28 | OSFontsHash / OSFontsNumber | `getAllAvaliableFontsAndItsHash` / `getFontsNumber` (VM signal) |
| 29–32 | ScreenColorDepth, TimeZone, AgentConnectionType, AgentSignalTypeCellular | |
| 33 / 34 | RdpConnection / RdpConnectionDuration | `rdpDetection` (`UIScreen.isCaptured`) + duration |
| 35 | LocationHash | |
| 36 | RSA_ApplicationKey | `getRSAApplicationKey` |
| 37–44 | GeoLocationInfo, Latitude, Longitude, Altitude, HorizontalAccuracy, AltitudeAccuracy, Timestamp, Status | geolocationProvider |
| 45 | SDK_VERSION | |
| 46–50 | PhoneCallState, Direction, Duration, Type, ActDur | callStateProvider (vishing correlation) |
| 51 | AccessibilityServices | |
| 52 | VoiceOver | `isVoiceOverOn` |
| 53 | AuthenticationInfo | |
| 54 | IsDeviceUnlocked | authInfoProvider |
| 55 | BioAuthFirstMethod | |
| 56 / 57 | HoursSinceAuthDbUpdateDetected / IsAuthDataKeychainStored | auth tamper signals |
| 58 / 59 | ShareScreen / ShareScreenInfo | shareScreenInfoProvider |
| 60 / 61 | DevicePortId / DeviceName | shareScreenInfoProvider |
| 62 | VpnConnection | `isVpnOn` |
| 63 | OtherAudioPlaying | |
| 64 | ScreenshotCounter | screenshot provider (CJK class) |
| 65–90 | **HoursSince\<App\>Install** ×26 | `FPInstalledAppsProvider.getAppHourseInstallTime:` |
| 91 / 92 | AppProcStartTime / AppDurationStartTime | |
| 93 | **Debugger** | `screenInfo` = **sysctl P_TRACED bitmask (02)** |
| 94 | FontInfo | |
| 95–101 | ButtonFontSize, FontFamilyNames, FontNamesForFamilyName, LabelFontSize, SmallSystemFontSize, SystemFont, SystemFontSize | fontInfoProvider |
| 102–105 | LocaleInfo, AvailableLocaleIdentifiers, PreferredLanguages, SystemLocale | localeInfoProvider |
| 106 | UserInterfaceIdiom | |
| 107 | Empty | sentinel |

### The 26 install-detection apps (metrics 65–90)

`FPFindApp.isAppInstalled:` (`0x1077b0650`) probes space-separated URL-scheme
lists (table `off_11658DCA0`) via `UIApplication canOpenURL:` — results cached
with first-detection date ("HoursSince…Install"):

| Metric | App | Schemes probed |
|---|---|---|
| 65–68 | AirDroid / AirCast / AirMirror / AnyDesk | `sandstudio-airdroid://` … `anydesk://` |
| 69 | ApowerMirror | `com.apowermirror://` (+ WeChat/QQ/Twitter SDK ids) |
| 70 | Discord | `discord://` |
| 71 | ISLLight | `isllight:// issc4635://` |
| 72 | LogMeIn | `logmein://` |
| 73 | AirDroid Remote Support | `sandstudio-support://` |
| 74 | Zoom | `zoomus:// zoomphonecall://` (+ WeChat ids) |
| 75 / 76 | SBPay / SbpPayS | `bank999999999999:// sbpay:// wallet-nav://` |
| 77 | Skype | `skype://` |
| 78 | RealVNC | `vnc://` |
| 79 | Supremo | `supremo-remote-desktop://` |
| 80 | Zoho Assist | `zohoassist://` |
| 81 | BeyondTrust | `bgcust://` |
| 82 | Госуслуги | `dlp://` |
| 83 | AWS Wickr | `wickrpro://` |
| 84 | Dust | (fb/google client ids) |
| 85–90 | Element, Session, SimpleX, TrusteePlus, Twinme, Wire | `element:// sgnl:// sessionmessenger:// simplex:// trusteeplus:// twinme:// wire://` |

Rationale: remote-support tools (AnyDesk/Zoom/Supremo/Zoho/BeyondTrust…) are the
standard "vishing helper" stack; the E2E messengers cover fraudster contact
channels.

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
