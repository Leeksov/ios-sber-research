# 11 — What the analytics actually sends (runtime capture)

Captured via the extended fishhook tweak (network swizzle + full CCCrypt
stream dumps), one real session on device.

## Endpoints (complete list)

| Endpoint | What |
|---|---|
| `startup.mobile.yandex.net/analytics/startup` | AppMetrica config GET — full device fingerprint in URL: deviceid, uuid, ifv, model iPhone16,2, locale, screen, `app_debuggable=0` |
| `report.appmetrica.yandex.net/report` | events — **two API keys**: `20799a27-fa80-4b36-b2db-0f8141f24180` (app analytics) and **`e6b66be8-3a00-493e-a314-84ade16e9d5f`** (the FraudMon/FP reporter — this exact UUID sits in the decrypted rpl pool #1!) |
| `firebaselogging-pa.googleapis.com` / `firebaseinstallations` | Firebase, project **`sberbank-online-beta-aab31`** |
| `res.online.sberbank.ru/PhizIC-res/mapicfg/*.xml` | remote app configuration (iphoneconfiguration[_beta]_sbolru.xml) |
| `pushserver.sberbank-tele.com` | push; `securityToken` = base64 JSON `{appPackage, appVersion, deviceModel, deviceUID, locale, osName/Version, providerUid, pushAddress, silentOnly, timeZoneOffset, version:"07-09-2017"}` |

## Wire format (AppMetrica `encrypted_request=1`)

```
protobuf event → gzip (PADDED — a 100 B payload inflates to 10.5 KB:
                  size obfuscation) → AES-128 one-shot CCCrypt
                  (unique key per request) → POST
```
Verified end-to-end: `cc-00074` (gzip 10 534 B → plaintext 100 B) encrypts to
10 544 B = network body 10 672 B − 128 B AppMetrica header.

## Decoded events (session sample, 50 unique payloads)

- `AppX Checks Start` / `AppX Checks Valid {"result":"already open"}` —
  **the "Checks" layer is ACTIVE** and reports its verdicts (corrects the
  earlier "dormant" observation)
- `{"dfid":{"tds":…,"fds":…,"boot_time":…}}` — disk free/total, boot time
- session pings `{event_id, "1", 0, {locale:"ru_BY", version:"17.7.0"}}`
- full device telemetry (deviceid 9994F445…, uuid 7006bcb5…, ifv) in URLs

## Local config storage (bonus find)

User's app state JSON (`FRONTAL_SETTINGS, ACCOUNTS, MY_HOMES, KIDSSBERCARDS,
CURRENCYRATES, TRANSFERS, SBERTHANKS, …` — 20–33 KB files) is cached
AES-256-**ECB** with a key present in plaintext in the hook log:
`Qcn4K98u44/dvBGNl/DSGCZ9/MMgbRvb` (32 ASCII chars → key bytes).

## Notes

- The full 108-metric FP fingerprint report was **not** sent in this session
  (no login flow); the `e6b66be8` reporter carried dfid/ping events only.
  Triggering login should surface the full report through the same hooks.
- Firebase crash telemetry (`firelog/batchlog`) — the same channel that
  crashed on `MinimumOSVersion` (see findings/10 & the fixed .tipa).
