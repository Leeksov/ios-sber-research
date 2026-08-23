# 02 — Frida detection (two vectors)

Both vectors live in `FPDeviceProvider` and feed bits 4 and 5 of the security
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

- There is **no** anti-ptrace / `PT_DENY_ATTACH`, no `sysctl` `P_TRACED` check, no
  `csops`/code-directory hash validation, and no `task_get_special_port` inspection
  in the FP SDK path — the local anti-debug surface here is just these two Frida
  probes. (`sysctl`/`task_swap_exception_ports` strings that exist in the binary
  belong to Firebase Crashlytics `FIRCLSProcess*` machinery, not to the RASP.)
- GDB/LLDB attach is *not* detected by the FP SDK itself; presumably the backend
  correlates other fingerprint anomalies instead.
