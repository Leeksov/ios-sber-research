# 05 — Anti-findings: things that look like protection but aren't the RASP

Triage hygiene: these symbols surface in every keyword sweep and are **not** part of
the app's own runtime protection.

## `bizoneCyberSecurity` / `bizoneCyberSecurityFacade`

Property of an obfuscated Swift service class
(`_TtC13Out23Desserts33LindaCatchupEzzgtheArebutGexample`, ivars include
`walletServicesFacade`, `bizoneCyberSecurityFacade`, `banScreenshotAvailability`).
This is the **in-app «Кибербезопасность» (Bi.Zone) feature section** — user-facing
security settings, anti-fraud call warnings, screenshot-ban toggles. Feature UI
wiring, not a runtime defense. Related app-side flags: `cyberSecurityService`,
`securityLevelRaitingService`, `bizoneCyberSecurityFacade`.

## `fraudMon` / `fraudMonReportProvider` / `_fraudMonSDK` / `configuredFraudMonInstance`

App-layer **wiring** of the SDK described in 00–03: an obfuscated manager class
(ivars `_sessionManager`, `_reachability`, `_fraudMonSDK <RSTFraudMonSDKInterface>`,
property `AccfiAebM2T`) plus feature flags (`isSendParamsToFraudMonEnabled`,
`fraudReportABTestKey`, `deeplinkFraudKey`) and UI (`fraudView`, `fraudBlock`,
`friendFraudSheetProvider` — the "possible scam" bottom sheets). The `fraudService`
family (`fraudCategoryIsBlockedInCalls`, …) is the warning UX, not detection.

## `YMM__YX_SSJailbreakCheck` (Yandex AppMetrica)

`+[YMM__YX_SSJailbreakCheck jailbroken]` (`0x111dedeb8`) and
`cydiaCheck` (`0x111dedfdc`) belong to **Yandex Mobile Metrica** (`YMM*` prefix,
~500 classes) — its anti-fraud module reports jailbreak status to AppMetrica.
Independent of Sber's FraudMon; same classic Cydia-string list
(`/Applications/Cydia.app` at `0x116ceea68`). Also `YMMDatabaseIntegrityManager` /
`integrityManager` — AppMetrica's own SQLite integrity, unrelated.

## `integrityManager`

See above — `YMMDatabaseIntegrityManager` (database corruption detection in
AppMetrica storage), not code integrity.

## `securityBridge` / `securityFramework` / `_securityPolicy`

App keystore/transport policy services (TLS pinning configuration layer of the
super-app networking stack). Not analyzed in depth here; not runtime anti-tamper.

## Crashlytics anti-debug-looking strings

`FIRCLSProcessDebuggerAttached`, `task_swap_exception_ports`, `sysctl kinfo_proc`,
`Debugger present - not installing handlers` — all Firebase Crashlytics
(`FIRCLS*`) signal-handler machinery. Present in every Crashlytics app; **not** an
anti-debug RASP (see 02 for the actual local debug-related checks).
