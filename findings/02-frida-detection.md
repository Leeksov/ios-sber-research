# 02 — Anti-debug & Frida detection

**Anti-debug lives in a third place** — `FPScreenInfoProvider` ("debugInfoProvider"
in the resolver wiring), whose name suggests screen info but is actually the
debugger detector feeding metric **93 `Debugger`**:

```c
// -[FPScreenInfoProvider isScreenLaunched]  @ 0x1077b2f44   ("screen launched" = DEBUGGER)
int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, [NSProcessInfo processIdentifier]};
struct kinfo_proc kp; size_t len = sizeof(kp);   // 648 bytes
sysctl(mib, 4, &kp, &len, NULL, 0);
return kp.kp_proc.p_flag & P_TRACED;             // decompiled as v6[33] & 8

// -[FPScreenInfoProvider screenInfo]  @ 0x1077b2f04 — packs the bitmask:
bit0 = isScreenLaunchable  (stub, always false on iOS — Android variant)
bit1 = isScreenLaunched    (P_TRACED set)
```

`sysctl(KERN_PROC_PID)` + `P_TRACED` — the classic check, hidden behind the most
innocent-sounding name in the SDK ("ScreenInfoProvider"). Cached in
`byte_118A4A258` after first detection.

## Frida vectors

Both live in `FPDeviceProvider` and feed bits 4 and 5 of the security
bitmask (see 01).

## Vector A — localhost port probe: `isFormatterInitialized:` (`0x1077b24ec`)

```c
// -[FPDeviceProvider isFormatterInitialized:] — name has nothing to do with formatters
int s = socket(AF_INET, SOCK_STREAM, 6);          // TCP
struct sockaddr_in sa = { .sin_port = htons(27042) };
inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
bool open = (connect(s, (struct sockaddr*)&sa, 16) == 0);
close(s);
return open;
```

- **27042 is frida-server's default listening port.** A successful `connect()` to
  `127.0.0.1:27042` ⇒ frida-server running on the device.
- The port is passed as the selector **argument** (`isFormatterInitialized:27042`),
  so the magic number never appears as an immediate in the caller — nice touch.
- Limitations: only the default port is probed; `frida-server -l 0.0.0.0:1234` or
  USB-based injection without a listening server is invisible to this check.

## Vector B — loaded-image name scan: `isDefaultsAccessible` (`0x1077b25b0`)

```c
uint32_t n = _dyld_image_count();
for (uint32_t i = 0; i < n; i++) {
    const char *name = _dyld_get_image_name(i);
    NSString *lower = [[NSString stringWithUTF8String:name] lowercaseString];
    if ([lower containsString:@"frida"])   // CFSTR("frida")
        return true;
}
return false;
```

- Catches frida gadgets loaded as dylibs (`frida-gadget.dylib` injected by a tweak).
- Substring match on the lowercase image path, so renaming the gadget dylib defeats
  it; frida loaded via `posix_spawn`+ptrace without a dylib image is invisible.

## Notes

- Anti-debug surface = `sysctl P_TRACED` (metric 93) + the two Frida probes below.
  No `PT_DENY_ATTACH`, no `csops`/code-directory validation, no
  `task_get_special_port` inspection found in the FP SDK path. (`sysctl` strings
  attributed to Crashlytics belong to `FIRCLSProcess*`; the FP check uses inline
  `sysctl()` with no diagnostic strings.)
- Emulator detection (metric 12 `Emulator` → `isMainFontUsed`, `0x1077b186c`) is a
  **stub on iOS**: `return [NSNumber numberWithInt:0]` — active only in the Android
  build of the same SDK.
