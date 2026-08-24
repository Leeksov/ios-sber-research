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
        NSURL *group = [[NSFileManager defaultManager]
            containerURLForSecurityApplicationGroupIdentifier:@"group.org.acc.help"];
        if (group) {
            dir = [group.path stringByAppendingPathComponent:@"sberpackdump"];
        } else {
            dir = [NSTemporaryDirectory() stringByAppendingPathComponent:@"sberpackdump"];
        }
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
        v = [NSValue valueWithPointer:(void *)(uintptr_t)((uintptr_t)e | ((uintptr_t)d << 32))];
        // store two pointers via a small heap struct instead
        void **pair = malloc(2 * sizeof(void *));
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
    Log(@"CCCrypt op=%d key=%@ iv=%@ in=%zu out=%zu head_out=%@",
        op, Hex(key, keyLength, 32), Hex(iv, 16, 16), dataInLength,
        dataOutMoved ? *dataOutMoved : 0, Hex(dataOut, dataOutMoved ? *dataOutMoved : 0, 32));
    return r;
}

__attribute__((constructor))
static void init(void) {
    g_lock = [[NSLock alloc] init];
    g_streams = [NSMutableDictionary new];

    struct rebinding r[] = {
        {"CCCryptorCreate",   (void *)hook_CCCryptorCreate,   (void **)&orig_CCCryptorCreate},
        {"CCCryptorUpdate",   (void *)hook_CCCryptorUpdate,   (void **)&orig_CCCryptorUpdate},
        {"CCCryptorFinal",    (void *)hook_CCCryptorFinal,    (void **)&orig_CCCryptorFinal},
        {"CCCryptorRelease",  (void *)hook_CCCryptorRelease,  (void **)&orig_CCCryptorRelease},
        {"CCKeyDerivationPBKDF", (void *)hook_CCKDF,          (void **)&orig_CCKDF},
        {"CCCrypt",           (void *)hook_CCCrypt,           (void **)&orig_CCCrypt},
    };
    int failed = rebind_symbols(r, sizeof(r) / sizeof(r[0]));
    Log(@"loaded into %@ (pid %d), rebind failed=%d, dumping to %@",
        [[NSBundle mainBundle] bundleIdentifier], getpid(), failed, DumpDir());
}
