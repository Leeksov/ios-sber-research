# Decrypted string pools

Static-decrypted artifacts from the `rpl` string-pool framework (see
`findings/07-strings-pool.md`). Generated with `scripts/decrypt_rpl_pool.py`
plus offsets-table parsing; reproducible offline, no runtime needed.

| File | Binary | Pool | Formula |
|---|---|---|---|
| `main_binary_pool1.txt` | `FamilyBudget` | #1 in-binary, 23 527 B @ `0x11857BF78` | `b[i] - i - ((((i>>2)*0x20820821)>>33)&0xFC) - 0x23` |
| `push_extension_pool1.txt` | `PushNotificationsContentExtension` | #1 in-binary, 8 182 B @ `0x101E9C050` | `b[i] + 19*(i//19) - i - 0x52` |
| `calldir_FilesBundle_content_s.txt` | `CallDirectoryExtension` | #2 bundle resource (`FilesBundle.bundle/content_s`, 49 950 B) | plaintext on disk |

Each pool is addressed through a static u32 `(start,end)` offsets table
(`addresses` for pool #2) — entries are dumped as `[idx] string`; raw printable
fragments beyond the dumped table range are appended with `+offset`.

Notes:

- **Pool #2 of the main binary is not in the .app**: every module resolves
  `FilesBundle.bundle/{addresses, content_s}` via `pathForResource:`. The push
  extension ships its FilesBundle *inside the encrypted SberArchive pack*
  (`products_responsive_release.fvr` + `turnout_urinogenous_plastin`) and
  writes it out during `prepare()` before mmapping it; the main binary gets
  its copy via the AppX/CDN pipeline. The only plaintext on-disk sample in this
  build ships in the CallDirectory extension — dumped here.
- Pool #2 contains the runtime-only literals, e.g. the `x-token` header name
  used by the extension's Bi.Zone API and the push-payload attribute keys
  (`attributes.TranAmount`, `attributes.AccountBalance`, …).
- CallDirectory has **no** in-binary pool #1 decryptor — it relies on its
  shipped FilesBundle entirely.
