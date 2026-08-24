/**
 * SberPackDump — runtime crypto tracer for SberArchive packs (research).
 *
 * fishhook-based dylib (no substrate/ellekit symbols needed) that interposes
 * the CommonCrypto entry points used by SberArchive (see findings/09–10):
 *
 *   CCKeyDerivationPBKDF  → dumps password, salt, rounds, derived AES key
 *   CCCryptorCreate       → dumps op/alg/options, key, IV, per-cryptor files
 *   CCCryptorUpdate       → dumps full in/out streams per cryptor
 *   CCCryptorFinal        → flushes tail block
 *   CCCryptorRelease      → closes streams
 *
 * Output: <app-group-or-tmp>/sberpackdump/log.txt + stream files
 *         cryptor-<ptr>-enc.bin / cryptor-<ptr>-dec.bin
 *
 * Build: see Makefile (Theos, rootless). Filter covers the app and the
 * extensions that run the unpacker (PushNotifications* / CallDirectory).
 *
 * Note: the app's FP SDK only scans image names for "frida" and reports
 * telemetry server-side (findings/01–02) — local dumping is unaffected.
 */

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#include <dlfcn.h>
#include <stdio.h>
#include "fishhook.h"

static NSString *g_dir;

static NSString *DumpDir(void) {
    static NSString *dir;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // per-process Documents dir (works for the app and every extension)
        dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/sberpackdump"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        g_dir = dir;
    });
    return dir;
}

static void Log(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"%@ %@\n",
                      [NSDate date], msg];
    NSString *path = [DumpDir() stringByAppendingPathComponent:@"log.txt"];
    FILE *f = fopen(path.fileSystemRepresentation, "a");
    if (f) {
        fputs(line.UTF8String, f);
        fclose(f);
    }
    NSLog(@"[SberPackDump] %@", msg);
}

static NSString *Hex(const void *buf, size_t len, size_t max) {
    if (!buf) return @"(null)";
    const uint8_t *b = (const uint8_t *)buf;
    NSMutableString *s = [NSMutableString string];
    for (size_t i = 0; i < len && i < max; i++)
        [s appendFormat:@"%02x", b[i]];
    if (len > max) [s appendFormat:@"…(%zu B)", len];
    return s;
}

static NSString *MaybeUtf8(const void *buf, size_t len) {
    if (!buf || len == 0 || len > 4096) return @"";
    NSData *d = [NSData dataWithBytes:buf length:len];
    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    return s ? [NSString stringWithFormat:@" utf8=%@", s] : @"";
}

// ---------------------------------------------------------------------------
// per-cryptor stream files: <ptr>-enc.bin = ciphertext fed in, <ptr>-dec.bin =
// plaintext produced. Enough to reconstruct the whole pack flow offline.
static NSLock *g_lock;
static NSMutableDictionary<NSNumber *, NSValue *> *g_streams; // ptr -> {FILE* enc, FILE* dec}

static void StreamsFor(CCCryptorRef ref, FILE **enc, FILE **dec) {
    [g_lock lock];
    NSValue *v = g_streams[@((uintptr_t)ref)];
    if (!v) {
        NSString *base = [DumpDir() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"cryptor-%p", ref]];
        FILE *e = fopen([[base stringByAppendingString:@"-enc.bin"] fileSystemRepresentation], "wb");
        FILE *d = fopen([[base stringByAppendingString:@"-dec.bin"] fileSystemRepresentation], "wb");
        void **pair = (void **)malloc(2 * sizeof(void *));
        pair[0] = e; pair[1] = d;
        g_streams[@((uintptr_t)ref)] = [NSValue valueWithPointer:pair];
        *enc = e; *dec = d;
    } else {
        void **pair = (void **)v.pointerValue;
        *enc = (FILE *)pair[0]; *dec = (FILE *)pair[1];
    }
    [g_lock unlock];
}

static void CloseStreams(CCCryptorRef ref) {
    [g_lock lock];
    NSValue *v = g_streams[@((uintptr_t)ref)];
    if (v) {
        void **pair = (void **)v.pointerValue;
        if (pair[0]) fclose((FILE *)pair[0]);
        if (pair[1]) fclose((FILE *)pair[1]);
        free(pair);
        [g_streams removeObjectForKey:@((uintptr_t)ref)];
    }
    [g_lock unlock];
}

// ---------------------------------------------------------------------------
static CCCryptorStatus (*orig_CCCryptorCreate)(CCOperation, CCAlgorithm, CCOptions,
                                               const void *, size_t, const void *,
                                               CCCryptorRef *);
static CCCryptorStatus hook_CCCryptorCreate(CCOperation op, CCAlgorithm alg, CCOptions options,
                                            const void *key, size_t keyLength,
                                            const void *iv, CCCryptorRef *cryptorRef) {
    CCCryptorStatus r = orig_CCCryptorCreate(op, alg, options, key, keyLength, iv, cryptorRef);
    Log(@"CCCryptorCreate op=%d alg=%d opts=%u key(%zu)=%@ iv=%@ → ref=%p status=%d",
        op, alg, options, keyLength, Hex(key, keyLength, 64), Hex(iv, 16, 16),
        cryptorRef ? *cryptorRef : NULL, r);
    return r;
}

static CCCryptorStatus (*orig_CCCryptorUpdate)(CCCryptorRef, const void *, size_t,
                                               void *, size_t, size_t *);
static CCCryptorStatus hook_CCCryptorUpdate(CCCryptorRef cryptorRef, const void *dataIn,
                                            size_t dataInLength, void *dataOut,
                                            size_t dataOutAvailable, size_t *dataOutMoved) {
    CCCryptorStatus r = orig_CCCryptorUpdate(cryptorRef, dataIn, dataInLength,
                                             dataOut, dataOutAvailable, dataOutMoved);
    FILE *enc, *dec;
    StreamsFor(cryptorRef, &enc, &dec);
    size_t moved = dataOutMoved ? *dataOutMoved : 0;
    if (enc && dataIn) fwrite(dataIn, 1, dataInLength, enc);
    if (dec && dataOut && moved) fwrite(dataOut, 1, moved, dec);
    Log(@"CCCryptorUpdate ref=%p in=%zuB out=%zuB head_in=%@ head_out=%@%@",
        cryptorRef, dataInLength, moved,
        Hex(dataIn, dataInLength, 32), Hex(dataOut, moved, 32), MaybeUtf8(dataOut, moved < 128 ? moved : 128));
    return r;
}

static CCCryptorStatus (*orig_CCCryptorFinal)(CCCryptorRef, void *, size_t, size_t *);
static CCCryptorStatus hook_CCCryptorFinal(CCCryptorRef cryptorRef, void *dataOut,
                                           size_t dataOutAvailable, size_t *dataOutMoved) {
    CCCryptorStatus r = orig_CCCryptorFinal(cryptorRef, dataOut, dataOutAvailable, dataOutMoved);
    FILE *enc, *dec;
    StreamsFor(cryptorRef, &enc, &dec);
    size_t moved = dataOutMoved ? *dataOutMoved : 0;
    if (dec && dataOut && moved) fwrite(dataOut, 1, moved, dec);
    Log(@"CCCryptorFinal ref=%p tail=%zuB status=%d", cryptorRef, moved, r);
    return r;
}

static CCCryptorStatus (*orig_CCCryptorRelease)(CCCryptorRef);
static CCCryptorStatus hook_CCCryptorRelease(CCCryptorRef cryptorRef) {
    Log(@"CCCryptorRelease ref=%p — closing streams", cryptorRef);
    CloseStreams(cryptorRef);
    return orig_CCCryptorRelease(cryptorRef);
}

static CCCryptorStatus (*orig_CCKDF)(CCPBKDFAlgorithm, const char *, size_t,
                                     const uint8_t *, size_t,
                                     CCPseudoRandomAlgorithm, unsigned,
                                     uint8_t *, size_t);
static CCCryptorStatus hook_CCKDF(CCPBKDFAlgorithm algorithm, const char *password,
                                  size_t passwordLen, const uint8_t *salt, size_t saltLen,
                                  CCPseudoRandomAlgorithm prf, unsigned rounds,
                                  uint8_t *derivedKey, size_t derivedKeyLen) {
    CCCryptorStatus r = orig_CCKDF(algorithm, password, passwordLen, salt, saltLen,
                                   prf, rounds, derivedKey, derivedKeyLen);
    Log(@"CCKeyDerivationPBKDF alg=%d prf=%d rounds=%u pwd(%zu)=%@%@ salt=%@ key=%@ status=%d",
        algorithm, prf, rounds, passwordLen,
        password ? [NSString stringWithUTF8String:password] : @"(null)",
        MaybeUtf8(password, passwordLen),
        Hex(salt, saltLen, 16), Hex(derivedKey, derivedKeyLen, 32), r);
    return r;
}

// one-shot variant, just in case
static CCCryptorStatus (*orig_CCCrypt)(CCOperation, CCAlgorithm, CCOptions,
                                       const void *, size_t, const void *,
                                       const void *, size_t, void *, size_t, size_t *);
static CCCryptorStatus hook_CCCrypt(CCOperation op, CCAlgorithm alg, CCOptions options,
                                    const void *key, size_t keyLength, const void *iv,
                                    const void *dataIn, size_t dataInLength,
                                    void *dataOut, size_t dataOutAvailable,
                                    size_t *dataOutMoved) {
    CCCryptorStatus r = orig_CCCrypt(op, alg, options, key, keyLength, iv, dataIn,
                                     dataInLength, dataOut, dataOutAvailable, dataOutMoved);
    {
        static int32_t cc_n = 0;
        int n = __sync_add_and_fetch(&cc_n, 1);
        size_t moved = dataOutMoved ? *dataOutMoved : 0;
        NSString *base = [DumpDir() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"cc-%05d-op%d", n, op]];
        if (dataIn && dataInLength) {
            NSString *p = [base stringByAppendingString:@"-in.bin"];
            [[NSData dataWithBytes:dataIn length:dataInLength] writeToFile:p atomically:YES];
        }
        if (dataOut && moved) {
            NSString *p2 = [base stringByAppendingString:@"-out.bin"];
            [[NSData dataWithBytes:dataOut length:moved] writeToFile:p2 atomically:YES];
        }
        Log(@"CCCrypt#%d op=%d key=%@ iv=%@ in=%zu out=%zu → %@",
            n, op, Hex(key, keyLength, 32), Hex(iv, 16, 16), dataInLength, moved, base.lastPathComponent);
    }
    return r;
}


// forward decls (definitions appended below)
static int hook_sysctl(int *, u_int, void *, size_t *, void *, size_t);
static void *hook_dlopen(const char *, int);
static uint32_t hook_dyld_image_count(void);
static const char *hook_dyld_get_image_name(uint32_t);
static kern_return_t hook_task_swap_exception_ports(mach_port_t, exception_mask_t, mach_port_t, exception_behavior_t, thread_state_flavor_t, exception_mask_t *, mach_msg_type_number_t *, exception_handler_array_t, exception_behavior_array_t, thread_state_flavor_array_t);
static FILE *hook_fopen(const char *, const char *);
static void hook_exit(int) __attribute__((noreturn));
static void hook_abort(void);
static void SwizzleNetwork(void);

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static void *(*orig_dlopen)(const char *, int);
static uint32_t (*orig_dyld_image_count)(void);
static const char *(*orig_dyld_get_image_name)(uint32_t);
static kern_return_t (*orig_task_swap_exception_ports)(mach_port_t, exception_mask_t, mach_port_t, exception_behavior_t, thread_state_flavor_t, exception_mask_t *, mach_msg_type_number_t *, exception_handler_array_t, exception_behavior_array_t, thread_state_flavor_array_t);
static FILE *(*orig_fopen)(const char *, const char *);
static void (*orig_exit)(int);
static void (*orig_abort)(void);

#include <sys/sysctl.h>
#include <mach/mach.h>

__attribute__((constructor))
static void init(void) {
    g_lock = [[NSLock alloc] init];
    g_streams = [NSMutableDictionary new];

    struct rebinding r[] = {
        {"sysctl",                   (void *)hook_sysctl,                   (void **)&orig_sysctl},
        {"dlopen",                   (void *)hook_dlopen,                   (void **)&orig_dlopen},
        {"_dyld_image_count",        (void *)hook_dyld_image_count,         (void **)&orig_dyld_image_count},
        {"_dyld_get_image_name",     (void *)hook_dyld_get_image_name,      (void **)&orig_dyld_get_image_name},
        {"task_swap_exception_ports",(void *)hook_task_swap_exception_ports,(void **)&orig_task_swap_exception_ports},
        {"fopen",                    (void *)hook_fopen,                    (void **)&orig_fopen},
        {"exit",                     (void *)hook_exit,                     (void **)&orig_exit},
        {"abort",                    (void *)hook_abort,                    (void **)&orig_abort},
        {"CCCryptorCreate",   (void *)hook_CCCryptorCreate,   (void **)&orig_CCCryptorCreate},
        {"CCCryptorUpdate",   (void *)hook_CCCryptorUpdate,   (void **)&orig_CCCryptorUpdate},
        {"CCCryptorFinal",    (void *)hook_CCCryptorFinal,    (void **)&orig_CCCryptorFinal},
        {"CCCryptorRelease",  (void *)hook_CCCryptorRelease,  (void **)&orig_CCCryptorRelease},
        {"CCKeyDerivationPBKDF", (void *)hook_CCKDF,          (void **)&orig_CCKDF},
        {"CCCrypt",           (void *)hook_CCCrypt,           (void **)&orig_CCCrypt},
    };
    int failed = rebind_symbols(r, sizeof(r) / sizeof(r[0]));
    SwizzleNetwork();
    Log(@"loaded into %@ (pid %d), rebind failed=%d, dumping to %@",
        [[NSBundle mainBundle] bundleIdentifier], getpid(), failed, DumpDir());
}

// ==========================================================================
// RASP-primitive tracing layer
// ==========================================================================
#include <sys/sysctl.h>
#include <mach/mach.h>

static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen) {
    int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    if (namelen >= 2 && name[0] == CTL_KERN && name[1] == KERN_PROC) {
        Log(@"sysctl KERN_PROC name=%d.%d.%d len=%u → traced (P_TRACED check?)",
            name[0], name[1], namelen > 2 ? name[2] : -1, namelen);
    }
    return r;
}

static void *hook_dlopen(const char *path, int mode) {
    Log(@"dlopen(\"%s\", %#x) backtrace-check", path ?: "(null)", mode);
    return orig_dlopen(path, mode);
}

static uint32_t hook_dyld_image_count(void) {
    uint32_t n = orig_dyld_image_count();
    Log(@"_dyld_image_count() = %u", n);
    return n;
}

static const char *hook_dyld_get_image_name(uint32_t idx) {
    const char *n = orig_dyld_get_image_name(idx);
    if (n) Log(@"_dyld_get_image_name(%u) = %s", idx, n);
    return n;
}

static kern_return_t hook_task_swap_exception_ports(mach_port_t task, exception_mask_t mask,
    mach_port_t port, exception_behavior_t behavior, thread_state_flavor_t flavor,
    exception_mask_t *masks, mach_msg_type_number_t *cnt, exception_handler_array_t handlers,
    exception_behavior_array_t behaviors, thread_state_flavor_array_t flavors) {
    Log(@"task_swap_exception_ports task=%x mask=%#x behavior=%d flavor=%d — %s",
        task, mask, behavior, flavor,
        (mask & 0x40) ? "EXC_BREAKPOINT: anti-debug or crash-handler" : "crash-handler");
    return orig_task_swap_exception_ports(task, mask, port, behavior, flavor,
                                           masks, cnt, handlers, behaviors, flavors);
}

static FILE *hook_fopen(const char *path, const char *mode) {
    if (path) {
        const char *markers[] = {"cydia", "Cydia", "substrate", "Substrate", "sileo",
                                 "jailbreak", "checkra1n", "palera1n", "frida", "Frida",
                                 "TweakInject", "/jb/", "/var/jb", "InjectionIII",
                                 "undecimus", "electra", "/etc/apt", "/bin/bash", 0};
        for (int i = 0; markers[i]; i++)
            if (strstr(path, markers[i])) { Log(@"fopen(\"%s\",\"%s\") ← RASP PROBE", path, mode); break; }
    }
    return orig_fopen(path, mode);
}

static void hook_exit(int code) {
    Log(@"*** exit(%d) CALLED — kill switch? ***", code);
    Log(@"backtrace: %@", [NSThread callStackSymbols]);
    orig_exit(code);
    __builtin_unreachable();
}

static void hook_abort(void) {
    Log(@"*** abort() CALLED — kill switch? ***");
    Log(@"backtrace: %@", [NSThread callStackSymbols]);
    orig_abort();
    __builtin_unreachable();
}


// ---------------------------------------------------------------------------
// network capture: outgoing analytics bodies
#include <objc/runtime.h>
static id (*orig_dataTask_req)(id, SEL, NSURLRequest *, id);
static id hook_dataTask_req(id self, SEL _cmd, NSURLRequest *req, id handler) {
    @try {
        NSURL *u = req.URL;
        if (![u.scheme isEqual:@"file"]) {
            static int32_t net_n = 0;
            int n = __sync_add_and_fetch(&net_n, 1);
            NSData *body = req.HTTPBody;
            NSString *base = [DumpDir() stringByAppendingPathComponent:
                [NSString stringWithFormat:@"net-%05d", n]];
            NSMutableString *hdr = [NSMutableString stringWithFormat:@"%@ %@\n", req.HTTPMethod, u.absoluteString];
            [req.allHTTPHeaderFields enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *s) {
                [hdr appendFormat:@"%@: %@\n", k, v]; }];
            [hdr writeToFile:[base stringByAppendingString:@"-headers.txt"]
                atomically:YES encoding:NSUTF8StringEncoding error:nil];
            if (body.length)
                [body writeToFile:[base stringByAppendingString:@"-body.bin"] atomically:YES];
            Log(@"NET#%d %@ %@ body=%luB", n, req.HTTPMethod, u.absoluteString,
                (unsigned long)body.length);
        }
    } @catch (id e) {}
    return orig_dataTask_req(self, _cmd, req, handler);
}

static void SwizzleNetwork(void) {
    Class c = objc_getClass("NSURLSession");
    SEL sel = sel_registerName("dataTaskWithRequest:completionHandler:");
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return;
    orig_dataTask_req = (id (*)(id, SEL, NSURLRequest *, id))(void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)hook_dataTask_req);
}
