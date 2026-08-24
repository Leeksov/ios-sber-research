# 08 — Bundle contents: provisioning, extensions, second Bi.Zone surface

## `embedded.mobileprovision`

| Field | Value |
|---|---|
| TeamName | **AISROK KAZAKHSTAN, TOO** (Sber's Kazakh legal entity) |
| AppIDName | `com org acc help app` (matches bundle id `org.acc.help`) |
| ProvisionsAllDevices | **true** — enterprise/in-house distribution, i.e. the "Internal Beta" channel |
| ExpirationDate | 2027-02-06 |

Confirms the build is a signed internal distribution, not App Store.

## `PlugIns/CallDirectoryExtension.appex` — fraud call blocking

`com.apple.callkit.call-directory` extension ("Online Call Directory Extension")
— the engine behind the app's `fraudCategoryIsBlockedInCalls` feature. Key facts:

- **Not stripped** (local symbols intact) — much easier to analyze than the main
  binary; its `nm` output is effectively a symbol map of the Bi.Zone mobile SDK.
- Contains the second **BZ\*** (Bi.Zone) class family:
  `BZAPIRequestHeadersBuilder` (+Factory), `BZAppEnvironment`, `BZCoreStorage`
  (`ApplicationId` in UserDefaults under `BZApplicationIdUserDefaultsName`),
  `BZCachingHelper`, `BZSimpleAPIRequest` / `BZDownloadAPIRequest` /
  `BZJSONAPIRequest` / `BZObjectAPIRequest` / `BZObjectArrayAPIRequest`.
- `ConstantBZHeader` (symbol at `0x101d561f8` in the extension) — plain CFString
  header names, recovered statically (chained-fixup pointer decode):

  ```
  App-Version, Os-Version, Device-Version, App-Id, application/json
  ```

  (Note the contrast: extension headers are plaintext, main-app fingerprint
  header is pool-encrypted.)
- Blocking data: `BZCallerID_blockVerdicts`, `BZCallerID_isReloadInitiatedByBlocking`
  — **block verdicts are downloaded from Bi.Zone** and fed to CallKit.
- `+[PNTExtensionsResourcesPreparer createWith:packPassword:]` — extension
  resource packs are **password-protected** (same SberArchive pipeline as 07).
- Obfuscated Swift classes present here too (`BPLByIWhetherBPMainAssembly`, …).

## `FilesBundle.bundle` (`{addresses, content_s}`)

This **is** rpl pool #2 (see 07): `initializeTextBundles` mmaps
`addresses` (u32 offset pairs) + `content_s` (string pool) into
`rpl_state @ 0x118589510`. In the extension's copy the content is plaintext
UTF-8 Russian localization; the pool format is the same framework used for the
main app's runtime-decoded literals (the main app's FilesBundle is not shipped
in the .app — presumably delivered by the AppX/SberArchive pipeline).

## `Assets.car` (97 MB)

Standard asset catalog. The SberArchive/PNG-LSB module payloads described in 07
are fetched from the CDN (`gf3iobp0oy.a.trbcdn.net`), not bundled here; Assets.car
is worth a sweep for unusually large PNGs when hunting stego payloads.

## `PushNotificationsContentExtension.appex` — encrypted push-UI packs

Two high-entropy resources ship next to the extension binary (names not
referenced anywhere in plaintext — runtime-decoded from the extension's own rpl
pool, which has its own `"rpl: Strings not inited"` copy):

| File | Size | Entropy | Reading |
|---|---|---|---|
| `products_responsive_release.fvr` | 118 B | 6.42 | encrypted **manifest**: first 0x20 B random (salt/nonce?), `+0x20` u64 LE `0x15E9B5` = 1 440 501 (plaintext size of the payload below), rest ciphertext |
| `turnout_urinogenous_plastin` | 1 183 488 B | **8.000** | AES-class encrypted payload (flat IC for all keylens — no repeating XOR) |

Interpretation: a **SberArchive pack** (07) carrying the rich-push web UI —
the extension renders notifications through `MPWebViewController`, and pool #1
strings list web-widget vocabulary (`responsive`, `products`, `carousel`,
`button`, …). The name `turnout_urinogenous_plastin` is the same word-salad
obfuscation family as the class names. Decryption requires the runtime
`packPassword` (`PNTExtensionsResourcesPreparer`) — not recoverable statically
from these files alone.

## Other bundle items

- `PlugIns/PushNotifications{Service,Content}Extension.appex` — push pipelines
  (SBPushKit per pool strings); Content extension also carries the `BluePill`
  module (`BPL*` classes).
- ~20 `.nib` files for the legacy news/agreement screens.
- `privacy-policy.pdf`, `ru.lproj`/`en.lproj` localization.
