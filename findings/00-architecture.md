# 00 — Architecture of the FP* (FraudMon) SDK

## Entry point / integration

The app talks to the SDK through protocol **`RSTFraudMonSDKInterface`**
(SberTech "RST" prefix family — `RSTFraudMonProtocol`, `RSTLoaderManagerProtocol`,
`RSTLegacyModuleProtocol`, `RSTDataStorageProtocol`).

Implementation class: obfuscated Swift class **`WordsimprovingBellies`**
(`0x10d3d7e60` region, module method table at `0x112a47540`), holding two ivars:
`provider` and `config`.

```
App (obfuscated fraudMon manager class, ivars:
     _sessionManager, _reachability, _fraudMonSDK <RSTFraudMonSDKInterface>)
      │
      ▼  sdkCollectedDataByTypeWithDataType: (NSUInteger type)      0x10d3d7fc4
WordsimprovingBellies  ──►  sub_10D3D7EB8  ──►  [provider report: type]
      │ init (0x10d3d7dac):
      │    FPConfiguration:
      │        cachingTime    = 86_400_000  (24 h)
      │        useRSAAppkey   = YES
      │        useAdvertiserID = NO
      ▼
[FPSDKFactory createWithConfiguration:]  (0x1077b29ec)
```

## FPSDKFactory wiring (`0x1077b29ec`)

`createWithConfiguration:` instantiates the whole provider graph:

| Provider | Purpose |
|---|---|
| `FPKeychainHelper` → `FPDeviceProviderStorage` | keychain persistence: **OSID** (random UUID, keychain item `OSIDKeychainName`), **RSA application key** |
| `FPDeviceProvider` | device signals **+ all security checks** (see 01/02) |
| `FPGeolocationProvider` (+`FPGPSLocationHelper`) | location |
| `FPCellularInfoProvider`, `FPNetworkInfoProvider`, `FPReachability` | network/carrier |
| `FPCallStateProvider`, `FPCalls`, `FPCall` | call state (vishing correlation) |
| `FPAuthInfoProvider` | auth session info |
| `FPShareScreenInfoProvider` | `UIScreen.isCaptured` — **screen sharing / RDP detection** (`rdpDetection`, `0x1077b0a68`), with session-duration tracking (`getRdpDuration`) |
| screenshot provider = CJK class `吾马艾杰艾娜诶比西吉屁JO比西吉屁` (`0x1077ae688`) | observes `UIApplicationUserDidTakeScreenshotNotification`, counts screenshots |
| `FPInstalledAppsProvider` (+`FPFindApp`) | installed-app enumeration (scheme probing) |
| `FPScreenInfoProvider`, `FPFontInfoProvider`, `FPLocaleInfoProvider` | screen / **fonts enumeration + hash** (VM/emulator signal) / locale |
| `FPInternetDataUsage` | raw `getifaddrs` traffic accounting |

All feed into **`FPMetricResolver`** → **`FPReportProvider`** → **`FPJSONReportSerializer`**
(see 03).

## Notable details

- Every `FP*` method decompiles with the `__rust` calling convention — the SDK core
  is written in **Rust** with an ObjC shim.
- `FPDeviceProvider.getOSID` generates a UUID once, persists it in the keychain
  (`FPDeviceProviderStorage.OSID`), i.e. a cross-reinstall device identifier.
- `getRSAApplicationKey` (`0x1077b08c0`): fetches/stores an RSA application key in
  the keychain, cached in NSUserDefaults under `RSA_APPKEY_NSUSERDEFAULTS_NAME`,
  sentinel value `"-1"` for "absent" — a server-issued attestation-ish key.
- Screen-capture detection distinguishes `"0"`/`"1"` states and measures the duration
  of continuous capture (`countRDPDuration`) — anti-fraud for remote-control scams.
