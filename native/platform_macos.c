// BloodDesk Native macOS (Apple Silicon arm64) Host — Zero-dependency pure C11.
// Dynamically loads CoreGraphics, VideoToolbox, CoreMedia, CoreVideo, CoreFoundation, and Security
// frameworks via dlopen so it builds with plain clang -std=c11 with zero external dependencies!
// Features: Multi-monitor CoreGraphics capture, Apple Silicon VideoToolbox hardware H.265/HEVC + H.264 + HDR10 Main10,
// CGEvent mouse/keyboard/Unicode injection, pbcopy/pbpaste clipboard, Security.framework P-256 ECDSA,
// CGDisplaySetDisplayMode Auto Screen-Match, BloodHTTP 4 GiB streaming file I/O, and Wake-on-LAN.

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

// ---- Minimal Apple CoreFoundation / CoreGraphics / VideoToolbox / Security ABI types ----
typedef const void *CFTypeRef;
typedef const void *CFStringRef;
typedef const void *CFDictionaryRef;
typedef void *CFMutableDictionaryRef;
typedef const void *CFDataRef;
typedef const void *CFNumberRef;
typedef const void *CFArrayRef;
typedef const void *CFAllocatorRef;
typedef long CFIndex;
typedef uint32_t CGDirectDisplayID;
typedef void *CGImageRef;
typedef void *CGContextRef;
typedef void *CGColorSpaceRef;
typedef void *CGEventRef;
typedef void *CGDisplayModeRef;
typedef void *VTCompressionSessionRef;
typedef void *CVPixelBufferRef;
typedef void *CMSampleBufferRef;
typedef void *CMBlockBufferRef;
typedef void *CMFormatDescriptionRef;
typedef void *SecKeyRef;
typedef struct { double x; double y; } CGPoint;
typedef struct { double width; double height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct { int64_t value; int32_t timescale; uint32_t flags; int64_t epoch; } CMTime;

// Function pointer typedefs (resolved once via dlopen)
typedef CGDirectDisplayID (*pCGMainDisplayID)(void);
typedef int32_t (*pCGGetActiveDisplayList)(uint32_t, CGDirectDisplayID *, uint32_t *);
typedef size_t (*pCGDisplayPixelsWide)(CGDirectDisplayID);
typedef size_t (*pCGDisplayPixelsHigh)(CGDirectDisplayID);
typedef CGRect (*pCGDisplayBounds)(CGDirectDisplayID);
typedef bool (*pCGPreflightScreenCaptureAccess)(void);
typedef CGImageRef (*pCGDisplayCreateImage)(CGDirectDisplayID);
typedef void (*pCGImageRelease)(CGImageRef);
typedef CGColorSpaceRef (*pCGColorSpaceCreateDeviceRGB)(void);
typedef void (*pCGColorSpaceRelease)(CGColorSpaceRef);
typedef CGContextRef (*pCGBitmapContextCreate)(void *, size_t, size_t, size_t, size_t, CGColorSpaceRef, uint32_t);
typedef void (*pCGContextDrawImage)(CGContextRef, CGRect, CGImageRef);
typedef void (*pCGContextRelease)(CGContextRef);
typedef CGEventRef (*pCGEventCreateMouseEvent)(void *, uint32_t, CGPoint, uint32_t);
typedef void (*pCGEventSetIntegerValueField)(CGEventRef, uint32_t, int64_t);
typedef CGEventRef (*pCGEventCreateScrollWheelEvent)(void *, uint32_t, uint32_t, int32_t, ...);
typedef CGEventRef (*pCGEventCreateKeyboardEvent)(void *, uint16_t, int);
typedef void (*pCGEventKeyboardSetUnicodeString)(CGEventRef, unsigned long, const uint16_t *);
typedef void (*pCGEventPost)(uint32_t, CGEventRef);
typedef void (*pCFRelease)(CFTypeRef);
typedef const uint8_t *(*pCFDataGetBytePtr)(CFDataRef);
typedef CFIndex (*pCFDataGetLength)(CFDataRef);
typedef CFDataRef (*pCFDataCreate)(CFAllocatorRef, const uint8_t *, CFIndex);
typedef CFMutableDictionaryRef (*pCFDictionaryCreateMutable)(CFAllocatorRef, CFIndex, const void *, const void *);
typedef void (*pCFDictionarySetValue)(CFMutableDictionaryRef, const void *, const void *);
typedef CFNumberRef (*pCFNumberCreate)(CFAllocatorRef, CFIndex, const void *);
typedef CFStringRef (*pCFStringCreateWithCString)(CFAllocatorRef, const char *, uint32_t);
typedef CFArrayRef (*pCGDisplayCopyAllDisplayModes)(CGDirectDisplayID, CFDictionaryRef);
typedef CFIndex (*pCFArrayGetCount)(CFArrayRef);
typedef const void *(*pCFArrayGetValueAtIndex)(CFArrayRef, CFIndex);
typedef CGDisplayModeRef (*pCGDisplayCopyDisplayMode)(CGDirectDisplayID);
typedef size_t (*pCGDisplayModeGetWidth)(CGDisplayModeRef);
typedef size_t (*pCGDisplayModeGetHeight)(CGDisplayModeRef);
typedef double (*pCGDisplayModeGetRefreshRate)(CGDisplayModeRef);
typedef int32_t (*pCGDisplaySetDisplayMode)(CGDirectDisplayID, CGDisplayModeRef, CFDictionaryRef);
typedef void (*pCGDisplayModeRelease)(CGDisplayModeRef);

typedef SecKeyRef (*pSecKeyCreateRandomKey)(CFDictionaryRef, CFTypeRef *);
typedef SecKeyRef (*pSecKeyCopyPublicKey)(SecKeyRef);
typedef CFDataRef (*pSecKeyCopyExternalRepresentation)(SecKeyRef, CFTypeRef *);
typedef CFDataRef (*pSecKeyCreateSignature)(SecKeyRef, CFStringRef, CFDataRef, CFTypeRef *);

typedef void (*VTCompressionOutputCallback)(void *, void *, int32_t, uint32_t, CMSampleBufferRef);
typedef int32_t (*pVTCompressionSessionCreate)(CFAllocatorRef, int32_t, int32_t, uint32_t, CFDictionaryRef, CFDictionaryRef, CFAllocatorRef, VTCompressionOutputCallback, void *, VTCompressionSessionRef *);
typedef int32_t (*pVTSessionSetProperty)(void *, CFStringRef, CFTypeRef);
typedef int32_t (*pVTCompressionSessionPrepareToEncodeFrames)(VTCompressionSessionRef);
typedef int32_t (*pVTCompressionSessionEncodeFrame)(VTCompressionSessionRef, CVPixelBufferRef, CMTime, CMTime, CFDictionaryRef, void *, uint32_t *);
typedef int32_t (*pVTCompressionSessionCompleteFrames)(VTCompressionSessionRef, CMTime);
typedef void (*pVTCompressionSessionInvalidate)(VTCompressionSessionRef);
typedef int32_t (*pCVPixelBufferCreate)(CFAllocatorRef, size_t, size_t, uint32_t, CFDictionaryRef, CVPixelBufferRef *);
typedef int32_t (*pCVPixelBufferLockBaseAddress)(CVPixelBufferRef, uint64_t);
typedef int32_t (*pCVPixelBufferUnlockBaseAddress)(CVPixelBufferRef, uint64_t);
typedef void *(*pCVPixelBufferGetBaseAddress)(CVPixelBufferRef);
typedef size_t (*pCVPixelBufferGetBytesPerRow)(CVPixelBufferRef);
typedef CMBlockBufferRef (*pCMSampleBufferGetDataBuffer)(CMSampleBufferRef);
typedef CMFormatDescriptionRef (*pCMSampleBufferGetFormatDescription)(CMSampleBufferRef);
typedef int32_t (*pCMBlockBufferGetDataPointer)(CMBlockBufferRef, size_t, size_t *, size_t *, char **);
typedef int32_t (*pCMVideoFormatDescriptionGetH264ParameterSetAtIndex)(CMFormatDescriptionRef, size_t, const uint8_t **, size_t *, size_t *, int *);
typedef int32_t (*pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex)(CMFormatDescriptionRef, size_t, const uint8_t **, size_t *, size_t *, int *);

static int g_mac_loaded = 0;
static pCGMainDisplayID g_CGMainDisplayID;
static pCGGetActiveDisplayList g_CGGetActiveDisplayList;
static pCGDisplayPixelsWide g_CGDisplayPixelsWide;
static pCGDisplayPixelsHigh g_CGDisplayPixelsHigh;
static pCGDisplayBounds g_CGDisplayBounds;
static pCGPreflightScreenCaptureAccess g_CGPreflightScreenCaptureAccess;
static pCGDisplayCreateImage g_CGDisplayCreateImage;
static pCGImageRelease g_CGImageRelease;
static pCGColorSpaceCreateDeviceRGB g_CGColorSpaceCreateDeviceRGB;
static pCGColorSpaceRelease g_CGColorSpaceRelease;
static pCGBitmapContextCreate g_CGBitmapContextCreate;
static pCGContextDrawImage g_CGContextDrawImage;
static pCGContextRelease g_CGContextRelease;
static pCGEventCreateMouseEvent g_CGEventCreateMouseEvent;
static pCGEventSetIntegerValueField g_CGEventSetIntegerValueField;
static pCGEventCreateScrollWheelEvent g_CGEventCreateScrollWheelEvent;
static pCGEventCreateKeyboardEvent g_CGEventCreateKeyboardEvent;
static pCGEventKeyboardSetUnicodeString g_CGEventKeyboardSetUnicodeString;
static pCGEventPost g_CGEventPost;
static pCFRelease g_CFRelease;
static pCFDataGetBytePtr g_CFDataGetBytePtr;
static pCFDataGetLength g_CFDataGetLength;
static pCFDataCreate g_CFDataCreate;
static pCFDictionaryCreateMutable g_CFDictionaryCreateMutable;
static pCFDictionarySetValue g_CFDictionarySetValue;
static pCFNumberCreate g_CFNumberCreate;
static pCFStringCreateWithCString g_CFStringCreateWithCString;
static pCGDisplayCopyAllDisplayModes g_CGDisplayCopyAllDisplayModes;
static pCFArrayGetCount g_CFArrayGetCount;
static pCFArrayGetValueAtIndex g_CFArrayGetValueAtIndex;
static pCGDisplayCopyDisplayMode g_CGDisplayCopyDisplayMode;
static pCGDisplayModeGetWidth g_CGDisplayModeGetWidth;
static pCGDisplayModeGetHeight g_CGDisplayModeGetHeight;
static pCGDisplayModeGetRefreshRate g_CGDisplayModeGetRefreshRate;
static pCGDisplaySetDisplayMode g_CGDisplaySetDisplayMode;
static pCGDisplayModeRelease g_CGDisplayModeRelease;
static const void *g_kCFBooleanTrue;
static const void *g_kCFBooleanFalse;
static const void *g_kCFTypeDictionaryKeyCallBacks;
static const void *g_kCFTypeDictionaryValueCallBacks;

static pSecKeyCreateRandomKey g_SecKeyCreateRandomKey;
static pSecKeyCopyPublicKey g_SecKeyCopyPublicKey;
static pSecKeyCopyExternalRepresentation g_SecKeyCopyExternalRepresentation;
static pSecKeyCreateSignature g_SecKeyCreateSignature;
static CFTypeRef g_kSecAttrKeyType, g_kSecAttrKeyTypeECSECPrimeRandom, g_kSecAttrKeySizeInBits, g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256;

static pVTCompressionSessionCreate g_VTCreate;
static pVTSessionSetProperty g_VTSetProp;
static pVTCompressionSessionPrepareToEncodeFrames g_VTPrepare;
static pVTCompressionSessionEncodeFrame g_VTEncode;
static pVTCompressionSessionCompleteFrames g_VTComplete;
static pVTCompressionSessionInvalidate g_VTInvalidate;
static pCVPixelBufferCreate g_CVPBCreate;
static pCVPixelBufferLockBaseAddress g_CVPBLock;
static pCVPixelBufferUnlockBaseAddress g_CVPBUnlock;
static pCVPixelBufferGetBaseAddress g_CVPBBase;
static pCVPixelBufferGetBytesPerRow g_CVPBStride;
static pCMSampleBufferGetDataBuffer g_CMGetDataBuf;
static pCMSampleBufferGetFormatDescription g_CMGetFmt;
static pCMBlockBufferGetDataPointer g_CMBlockPtr;
static pCMVideoFormatDescriptionGetH264ParameterSetAtIndex g_CMH264PS;
static pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex g_CMHEVCPS;
static CFStringRef g_kVTPropAvgBitRate;

static int load_apple_frameworks(void) {
    if (g_mac_loaded) return 1;
    g_mac_loaded = 1;
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
    void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
    void *cv = dlopen("/System/Library/Frameworks/CoreVideo.framework/CoreVideo", RTLD_LAZY);
    void *cm = dlopen("/System/Library/Frameworks/CoreMedia.framework/CoreMedia", RTLD_LAZY);

    if (cf) {
        g_CFRelease = (pCFRelease)dlsym(cf, "CFRelease");
        g_CFDataGetBytePtr = (pCFDataGetBytePtr)dlsym(cf, "CFDataGetBytePtr");
        g_CFDataGetLength = (pCFDataGetLength)dlsym(cf, "CFDataGetLength");
        g_CFDataCreate = (pCFDataCreate)dlsym(cf, "CFDataCreate");
        g_CFDictionaryCreateMutable = (pCFDictionaryCreateMutable)dlsym(cf, "CFDictionaryCreateMutable");
        g_CFDictionarySetValue = (pCFDictionarySetValue)dlsym(cf, "CFDictionarySetValue");
        g_CFNumberCreate = (pCFNumberCreate)dlsym(cf, "CFNumberCreate");
        g_CFStringCreateWithCString = (pCFStringCreateWithCString)dlsym(cf, "CFStringCreateWithCString");
        g_CFArrayGetCount = (pCFArrayGetCount)dlsym(cf, "CFArrayGetCount");
        g_CFArrayGetValueAtIndex = (pCFArrayGetValueAtIndex)dlsym(cf, "CFArrayGetValueAtIndex");
        CFTypeRef *pT = (CFTypeRef *)dlsym(cf, "kCFBooleanTrue");
        CFTypeRef *pF = (CFTypeRef *)dlsym(cf, "kCFBooleanFalse");
        if (pT) g_kCFBooleanTrue = *pT;
        if (pF) g_kCFBooleanFalse = *pF;
        g_kCFTypeDictionaryKeyCallBacks = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
        g_kCFTypeDictionaryValueCallBacks = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
    }
    if (cg) {
        g_CGMainDisplayID = (pCGMainDisplayID)dlsym(cg, "CGMainDisplayID");
        g_CGGetActiveDisplayList = (pCGGetActiveDisplayList)dlsym(cg, "CGGetActiveDisplayList");
        g_CGDisplayPixelsWide = (pCGDisplayPixelsWide)dlsym(cg, "CGDisplayPixelsWide");
        g_CGDisplayPixelsHigh = (pCGDisplayPixelsHigh)dlsym(cg, "CGDisplayPixelsHigh");
        g_CGDisplayBounds = (pCGDisplayBounds)dlsym(cg, "CGDisplayBounds");
        g_CGPreflightScreenCaptureAccess = (pCGPreflightScreenCaptureAccess)dlsym(cg, "CGPreflightScreenCaptureAccess");
        g_CGDisplayCreateImage = (pCGDisplayCreateImage)dlsym(cg, "CGDisplayCreateImage");
        g_CGImageRelease = (pCGImageRelease)dlsym(cg, "CGImageRelease");
        g_CGColorSpaceCreateDeviceRGB = (pCGColorSpaceCreateDeviceRGB)dlsym(cg, "CGColorSpaceCreateDeviceRGB");
        g_CGColorSpaceRelease = (pCGColorSpaceRelease)dlsym(cg, "CGColorSpaceRelease");
        g_CGBitmapContextCreate = (pCGBitmapContextCreate)dlsym(cg, "CGBitmapContextCreate");
        g_CGContextDrawImage = (pCGContextDrawImage)dlsym(cg, "CGContextDrawImage");
        g_CGContextRelease = (pCGContextRelease)dlsym(cg, "CGContextRelease");
        g_CGEventCreateMouseEvent = (pCGEventCreateMouseEvent)dlsym(cg, "CGEventCreateMouseEvent");
        g_CGEventSetIntegerValueField = (pCGEventSetIntegerValueField)dlsym(cg, "CGEventSetIntegerValueField");
        g_CGEventCreateScrollWheelEvent = (pCGEventCreateScrollWheelEvent)dlsym(cg, "CGEventCreateScrollWheelEvent");
        g_CGEventCreateKeyboardEvent = (pCGEventCreateKeyboardEvent)dlsym(cg, "CGEventCreateKeyboardEvent");
        g_CGEventKeyboardSetUnicodeString = (pCGEventKeyboardSetUnicodeString)dlsym(cg, "CGEventKeyboardSetUnicodeString");
        g_CGEventPost = (pCGEventPost)dlsym(cg, "CGEventPost");
        g_CGDisplayCopyAllDisplayModes = (pCGDisplayCopyAllDisplayModes)dlsym(cg, "CGDisplayCopyAllDisplayModes");
        g_CGDisplayCopyDisplayMode = (pCGDisplayCopyDisplayMode)dlsym(cg, "CGDisplayCopyDisplayMode");
        g_CGDisplayModeGetWidth = (pCGDisplayModeGetWidth)dlsym(cg, "CGDisplayModeGetWidth");
        g_CGDisplayModeGetHeight = (pCGDisplayModeGetHeight)dlsym(cg, "CGDisplayModeGetHeight");
        g_CGDisplayModeGetRefreshRate = (pCGDisplayModeGetRefreshRate)dlsym(cg, "CGDisplayModeGetRefreshRate");
        g_CGDisplaySetDisplayMode = (pCGDisplaySetDisplayMode)dlsym(cg, "CGDisplaySetDisplayMode");
        g_CGDisplayModeRelease = (pCGDisplayModeRelease)dlsym(cg, "CGDisplayModeRelease");
    }
    if (sec) {
        g_SecKeyCreateRandomKey = (pSecKeyCreateRandomKey)dlsym(sec, "SecKeyCreateRandomKey");
        g_SecKeyCopyPublicKey = (pSecKeyCopyPublicKey)dlsym(sec, "SecKeyCopyPublicKey");
        g_SecKeyCopyExternalRepresentation = (pSecKeyCopyExternalRepresentation)dlsym(sec, "SecKeyCopyExternalRepresentation");
        g_SecKeyCreateSignature = (pSecKeyCreateSignature)dlsym(sec, "SecKeyCreateSignature");
        CFTypeRef *a = (CFTypeRef *)dlsym(sec, "kSecAttrKeyType");
        CFTypeRef *b = (CFTypeRef *)dlsym(sec, "kSecAttrKeyTypeECSECPrimeRandom");
        CFTypeRef *c = (CFTypeRef *)dlsym(sec, "kSecAttrKeySizeInBits");
        CFTypeRef *d = (CFTypeRef *)dlsym(sec, "kSecKeyAlgorithmECDSASignatureDigestX962SHA256");
        if (a) g_kSecAttrKeyType = *a;
        if (b) g_kSecAttrKeyTypeECSECPrimeRandom = *b;
        if (c) g_kSecAttrKeySizeInBits = *c;
        if (d) g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256 = *d;
    }
    if (vt && cv && cm) {
        g_VTCreate = (pVTCompressionSessionCreate)dlsym(vt, "VTCompressionSessionCreate");
        g_VTSetProp = (pVTSessionSetProperty)dlsym(vt, "VTSessionSetProperty");
        g_VTPrepare = (pVTCompressionSessionPrepareToEncodeFrames)dlsym(vt, "VTCompressionSessionPrepareToEncodeFrames");
        g_VTEncode = (pVTCompressionSessionEncodeFrame)dlsym(vt, "VTCompressionSessionEncodeFrame");
        g_VTComplete = (pVTCompressionSessionCompleteFrames)dlsym(vt, "VTCompressionSessionCompleteFrames");
        g_VTInvalidate = (pVTCompressionSessionInvalidate)dlsym(vt, "VTCompressionSessionInvalidate");
        g_CVPBCreate = (pCVPixelBufferCreate)dlsym(cv, "CVPixelBufferCreate");
        g_CVPBLock = (pCVPixelBufferLockBaseAddress)dlsym(cv, "CVPixelBufferLockBaseAddress");
        g_CVPBUnlock = (pCVPixelBufferUnlockBaseAddress)dlsym(cv, "CVPixelBufferUnlockBaseAddress");
        g_CVPBBase = (pCVPixelBufferGetBaseAddress)dlsym(cv, "CVPixelBufferGetBaseAddress");
        g_CVPBStride = (pCVPixelBufferGetBytesPerRow)dlsym(cv, "CVPixelBufferGetBytesPerRow");
        g_CMGetDataBuf = (pCMSampleBufferGetDataBuffer)dlsym(cm, "CMSampleBufferGetDataBuffer");
        g_CMGetFmt = (pCMSampleBufferGetFormatDescription)dlsym(cm, "CMSampleBufferGetFormatDescription");
        g_CMBlockPtr = (pCMBlockBufferGetDataPointer)dlsym(cm, "CMBlockBufferGetDataPointer");
        g_CMH264PS = (pCMVideoFormatDescriptionGetH264ParameterSetAtIndex)dlsym(cm, "CMVideoFormatDescriptionGetH264ParameterSetAtIndex");
        g_CMHEVCPS = (pCMVideoFormatDescriptionGetHEVCParameterSetAtIndex)dlsym(cm, "CMVideoFormatDescriptionGetHEVCParameterSetAtIndex");
        CFStringRef *pBR = (CFStringRef *)dlsym(vt, "kVTCompressionPropertyKey_AverageBitRate");
        if (pBR) g_kVTPropAvgBitRate = *pBR;
    }
    return 1;
}

// Exit cleanly if the launching GUI parent process dies (Force Quit / SIGKILL).
static pthread_once_t g_parent_watch_once = PTHREAD_ONCE_INIT;
static pid_t g_watched_parent_pid = 0;

static void *mac_parent_watch_thread(void *arg) {
    (void)arg;
    pid_t ppid = g_watched_parent_pid;
    int kq = kqueue();
    if (kq < 0) return NULL;
    struct kevent ch, out;
    EV_SET(&ch, (uintptr_t)ppid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    if (kevent(kq, &ch, 1, NULL, 0, NULL) < 0) {
        int e = errno;
        close(kq);
        if (e == ESRCH) _exit(0);
        return NULL;
    }
    if (kill(ppid, 0) != 0 && errno == ESRCH) {
        close(kq);
        _exit(0);
    }
    for (;;) {
        int rc = kevent(kq, NULL, 0, &out, 1, NULL);
        if (rc > 0) {
            if ((out.flags & EV_ERROR) != 0) {
                if (out.data == ESRCH) { close(kq); _exit(0); }
                break;
            }
            if (out.filter == EVFILT_PROC && (out.fflags & NOTE_EXIT) != 0) {
                close(kq);
                _exit(0);
            }
        } else if (rc < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(kq);
    return NULL;
}

static void mac_parent_watch_init(void) {
    const char *env = getenv("BDK_PARENT_PID");
    if (!env || !env[0]) return;
    char *end = NULL;
    long v = strtol(env, &end, 10);
    if (!end || *end != '\0' || v <= 1 || v > 2147483647L) return;
    g_watched_parent_pid = (pid_t)v;
    pthread_attr_t attr;
    pthread_t th;
    if (pthread_attr_init(&attr) != 0) return;
    (void)pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    (void)pthread_create(&th, &attr, mac_parent_watch_thread, NULL);
    (void)pthread_attr_destroy(&attr);
}

static void bd_mac_watch_parent(void) {
    (void)pthread_once(&g_parent_watch_once, mac_parent_watch_init);
}

static int g_mac_scr_perm_warned = 0;

static void mac_check_screen_perm(void) {
    if (g_mac_scr_perm_warned) return;
    if (g_CGPreflightScreenCaptureAccess && !g_CGPreflightScreenCaptureAccess()) {
        g_mac_scr_perm_warned = 1;
        fprintf(stderr, "[blooddesk] Screen Recording permission missing. Enable BloodDesk in System Settings > Privacy & Security > Screen Recording and restart.\n");
        fflush(stderr);
    }
}

static CGDirectDisplayID g_mac_mons[16];
static uint32_t g_mac_mon_cnt = 0;
static int32_t g_mac_mon_idx = 0;

static CGDirectDisplayID active_mac_display(void) {
    load_apple_frameworks();
    if (g_CGGetActiveDisplayList) {
        uint32_t cnt = 0;
        if (g_CGGetActiveDisplayList(16, g_mac_mons, &cnt) == 0 && cnt > 0) {
            g_mac_mon_cnt = cnt;
            if (g_mac_mon_idx < 0 || (uint32_t)g_mac_mon_idx >= cnt) g_mac_mon_idx = 0;
            return g_mac_mons[g_mac_mon_idx];
        }
    }
    return g_CGMainDisplayID ? g_CGMainDisplayID() : 0;
}

// ---- Identity, Password, and Sandboxed BloodHTTP 4 GiB File Storage ----
static int get_config_dir(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) return 0;
    char app[384];
    snprintf(app, sizeof(app), "%s/Library/Application Support", home);
    mkdir(app, 0755);
    snprintf(out, cap, "%s/BloodDesk", app);
    mkdir(out, 0700);
    return 1;
}

int32_t bd_win_load_identity(uint8_t *out_seed, size_t cap) {
    bd_mac_watch_parent();
    if (!out_seed || cap < 32u) return -1;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return -2;
    snprintf(path, sizeof(path), "%s/identity.key", dir);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(out_seed, 1, 32, f);
    fclose(f);
    return n == 32 ? 32 : 0;
}

int32_t bd_win_save_identity(const uint8_t *seed, size_t len) {
    if (!seed || len != 32u) return -1;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return -2;
    snprintf(path, sizeof(path), "%s/identity.key", dir);
    FILE *f = fopen(path, "wb");
    if (!f) return -3;
    size_t n = fwrite(seed, 1, 32, f);
    fclose(f);
    chmod(path, 0600);
    return n == 32 ? 0 : -4;
}

int32_t bd_win_load_password_hash(uint8_t *dst, size_t cap) {
    if (!dst || cap < 64u) return 0;
    char dir[448], path[512];
    if (!get_config_dir(dir, sizeof(dir))) return 0;
    snprintf(path, sizeof(path), "%s/config.ini", dir);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[256];
    int32_t res = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "pass_hash=", 10) == 0) {
            char *val = line + 10;
            char *nl = strpbrk(val, "\r\n");
            if (nl) *nl = '\0';
            size_t len = strlen(val);
            if (len > 0 && len <= cap) { memcpy(dst, val, len); res = (int32_t)len; }
            break;
        }
    }
    fclose(f);
    return res;
}

static int mac_is_reserved_name(const char *s, size_t len) {
    size_t stem = len;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '.') { stem = i; break; }
    }
    while (stem > 0 && s[stem - 1] == ' ') stem--;
    if (stem == 3) {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'n') || (a == 'p' && b == 'r' && c == 'n') ||
               (a == 'a' && b == 'u' && c == 'x') || (a == 'n' && b == 'u' && c == 'l');
    }
    if (stem == 4 && s[3] >= '1' && s[3] <= '9') {
        char a = (char)(s[0] | 32), b = (char)(s[1] | 32), c = (char)(s[2] | 32);
        return (a == 'c' && b == 'o' && c == 'm') || (a == 'l' && b == 'p' && c == 't');
    }
    return 0;
}

static size_t mac_clean_utf8_filename(const uint8_t *name, size_t name_len, char *out, size_t out_cap, size_t max_bytes) {
    char tmp[512];
    size_t tlen = 0;
    if (max_bytes > sizeof(tmp) - 2) max_bytes = sizeof(tmp) - 2;
    if (max_bytes > out_cap - 2) max_bytes = out_cap - 2;
    for (size_t i = 0; i < name_len && tlen + 1 < sizeof(tmp); i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F || c == '\\' || c == '/' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') continue;
        tmp[tlen++] = (char)c;
    }
    size_t start = 0;
    while (start < tlen && (tmp[start] == '.' || tmp[start] == ' ')) start++;
    while (tlen > start && (tmp[tlen - 1] == '.' || tmp[tlen - 1] == ' ')) tlen--;
    if (start >= tlen) { memcpy(out, "file.bin", 9); return 8; }
    size_t len = tlen - start;
    memmove(tmp, tmp + start, len);
    tmp[len] = '\0';

    size_t dot = 0;
    for (size_t i = len; i > 0; i--) {
        if (tmp[i - 1] == '.') { dot = i - 1; break; }
    }
    size_t ext_len = (dot > 0 && (len - dot) <= 20) ? (len - dot) : 0;
    if (mac_is_reserved_name(tmp, len) && len + 1 < sizeof(tmp)) {
        memmove(tmp + 1, tmp, len + 1);
        tmp[0] = '_';
        len++;
        if (ext_len > 0) dot++;
    }
    if (len > max_bytes) {
        if (ext_len > 0 && ext_len < max_bytes) {
            size_t stem_lim = max_bytes - ext_len;
            while (stem_lim > 0 && ((uint8_t)tmp[stem_lim] & 0xC0u) == 0x80u) stem_lim--;
            while (stem_lim > 0 && tmp[stem_lim - 1] == ' ') stem_lim--;
            if (stem_lim == 0) { memcpy(out, "file", 4); memcpy(out + 4, tmp + dot, ext_len); out[4 + ext_len] = '\0'; return 4 + ext_len; }
            memcpy(out, tmp, stem_lim);
            memcpy(out + stem_lim, tmp + dot, ext_len);
            out[stem_lim + ext_len] = '\0';
            return stem_lim + ext_len;
        }
        size_t lim = max_bytes;
        while (lim > 0 && ((uint8_t)tmp[lim] & 0xC0u) == 0x80u) lim--;
        while (lim > 0 && (tmp[lim - 1] == '.' || tmp[lim - 1] == ' ')) lim--;
        if (lim == 0) { memcpy(out, "file.bin", 9); return 8; }
        memcpy(out, tmp, lim);
        out[lim] = '\0';
        return lim;
    }
    memcpy(out, tmp, len + 1);
    return len;
}

static int sanitize_mac_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    char clean[256];
    mac_clean_utf8_filename(name, name_len, clean, sizeof(clean), 180);
    const char *home = getenv("HOME");
    char dl[384], dir[448];
    snprintf(dl, sizeof(dl), "%s/Downloads", (home && home[0]) ? home : ".");
    mkdir(dl, 0755);
    snprintf(dir, sizeof(dir), "%s/BloodDesk", dl);
    mkdir(dir, 0755);
    int nw = snprintf(full, full_cap, "%s/%s", dir, clean);
    return (nw > 0 && (size_t)nw < full_cap);
}

static int resolve_existing_mac_download(const uint8_t *name, size_t name_len, char *full, size_t full_cap) {
    if (!name || name_len == 0 || !full || full_cap < 64u) return 0;
    if (name[0] == '.') return 0;
    for (size_t i = 0; i < name_len; i++) {
        uint8_t c = name[i];
        if (c < 0x20 || c == 0x7F || c == '/' || c == '\\' || c == '|') return 0;
    }
    if (name_len >= 5 && memcmp(name + name_len - 5, ".part", 5) == 0) return 0;
    const char *home = getenv("HOME");
    char dir[448];
    snprintf(dir, sizeof(dir), "%s/Downloads/BloodDesk", (home && home[0]) ? home : ".");
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    int found = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen == name_len && memcmp(nm, name, name_len) == 0) {
            int nw = snprintf(full, full_cap, "%s/%s", dir, nm);
            if (nw > 0 && (size_t)nw < full_cap) {
                struct stat st;
                if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) found = 1;
            }
            break;
        }
    }
    closedir(dp);
    return found;
}

static void mac_pick_unique_path(const char *base, char *out, size_t out_cap) {
    struct stat st;
    if (lstat(base, &st) != 0) {
        strncpy(out, base, out_cap - 1);
        out[out_cap - 1] = '\0';
        return;
    }
    const char *slash = strrchr(base, '/');
    const char *fname = slash ? (slash + 1) : base;
    const char *dot = strrchr(fname, '.');
    size_t ext_len = (dot && dot > fname && strlen(dot) <= 20) ? strlen(dot) : 0;
    size_t stem_len = ext_len > 0 ? (size_t)(dot - base) : strlen(base);
    for (int idx = 2; idx < 1000; idx++) {
        int nw = ext_len > 0
            ? snprintf(out, out_cap, "%.*s (%d)%s", (int)stem_len, base, idx, dot)
            : snprintf(out, out_cap, "%s (%d)", base, idx);
        if (nw > 0 && (size_t)nw < out_cap && lstat(out, &st) != 0) return;
    }
    strncpy(out, base, out_cap - 1);
    out[out_cap - 1] = '\0';
}

static FILE    *g_wr_f = NULL;
static char     g_wr_path[624] = {0};
static char     g_wr_tmp[624] = {0};
static uint64_t g_wr_pos = 0;

static int mac_is_disk_full(int e) {
    return e == ENOSPC
#ifdef EDQUOT
        || e == EDQUOT
#endif
        ;
}

static FILE *bd_open_regular_nofollow(const char *path, int flags, mode_t mode, const char *stdio_mode) {
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK, mode);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = ELOOP;
        return NULL;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *fp = fdopen(fd, stdio_mode);
    if (!fp) close(fd);
    return fp;
}

static void mac_wr_abort(void) {
    if (g_wr_f) {
        fclose(g_wr_f);
        g_wr_f = NULL;
    }
    if (g_wr_tmp[0] != '\0') {
        unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
    }
    g_wr_path[0] = '\0';
    g_wr_pos = 0;
}

int32_t bd_win_file_write_chunk(const uint8_t *name, size_t name_len, uint64_t offset, const uint8_t *data, size_t data_len) {
    if (offset == UINT64_MAX || offset == (UINT64_MAX - 2ull)) {
        mac_wr_abort();
        return 0;
    }
    if (offset == (UINT64_MAX - 1ull)) {
        if (!g_wr_f || g_wr_tmp[0] == '\0' || g_wr_path[0] == '\0') return -5;
        errno = 0;
        int fl = fflush(g_wr_f);
        int fl_err = errno;
        errno = 0;
        int cl = fclose(g_wr_f);
        int cl_err = errno;
        g_wr_f = NULL;
        if (fl != 0 || cl != 0) {
            unlink(g_wr_tmp);
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            g_wr_pos = 0;
            return (mac_is_disk_full(fl_err) || mac_is_disk_full(cl_err)) ? -57 : -5;
        }
        char final_path[640];
        mac_pick_unique_path(g_wr_path, final_path, sizeof(final_path));
        errno = 0;
        int rn = rename(g_wr_tmp, final_path);
        int rn_err = errno;
        if (rn != 0) unlink(g_wr_tmp);
        g_wr_tmp[0] = '\0';
        g_wr_path[0] = '\0';
        g_wr_pos = 0;
        if (rn != 0) return mac_is_disk_full(rn_err) ? -57 : -5;
        return 0;
    }
    const uint64_t max_file = 4ull * 1024ull * 1024ull * 1024ull;
    if (!name || name_len == 0 || offset > max_file || (uint64_t)data_len > max_file - offset) return -1;
    char full[600];
    if (!sanitize_mac_download(name, name_len, full, sizeof(full))) return -1;
    if (!g_wr_f || offset == 0 || strcmp(full, g_wr_path) != 0) {
        mac_wr_abort();
        int nw = snprintf(g_wr_tmp, sizeof(g_wr_tmp), "%s.part", full);
        if (nw <= 0 || (size_t)nw >= sizeof(g_wr_tmp)) {
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return -2;
        }
        errno = 0;
        int oflags = (offset == 0) ? (O_WRONLY | O_CREAT | O_TRUNC) : (O_RDWR | O_CREAT);
        g_wr_f = bd_open_regular_nofollow(g_wr_tmp, oflags, 0600, offset == 0 ? "wb" : "r+b");
        if (!g_wr_f) {
            int e = errno;
            g_wr_tmp[0] = '\0';
            g_wr_path[0] = '\0';
            return mac_is_disk_full(e) ? -57 : -2;
        }
        setvbuf(g_wr_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_wr_path, full, sizeof(g_wr_path) - 1);
        g_wr_path[sizeof(g_wr_path) - 1] = '\0';
        g_wr_pos = 0;
    }
    if (offset != g_wr_pos) {
        if (fseeko(g_wr_f, (off_t)offset, SEEK_SET) != 0) { mac_wr_abort(); return -3; }
        g_wr_pos = offset;
    }
    errno = 0;
    size_t wr = (data && data_len > 0) ? fwrite(data, 1, data_len, g_wr_f) : 0;
    g_wr_pos += wr;
    if (wr != data_len) {
        return mac_is_disk_full(errno) ? -57 : -4;
    }
    return (int32_t)wr;
}

int64_t bd_win_file_size(const uint8_t *name, size_t name_len) {
    char full[600];
    if (!resolve_existing_mac_download(name, name_len, full, sizeof(full))) return -1;
    struct stat st;
    if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    return (int64_t)st.st_size;
}

int32_t bd_win_file_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 2u) return 0;
    const char *home = getenv("HOME");
    char dir[448];
    snprintf(dir, sizeof(dir), "%s/Downloads/BloodDesk", (home && home[0]) ? home : ".");
    DIR *dp = opendir(dir);
    if (!dp) return 0;
    size_t pos = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (!nm || nm[0] == '.') continue;
        size_t nlen = strlen(nm);
        if (nlen >= 5 && strcmp(nm + nlen - 5, ".part") == 0) continue;
        if (strchr(nm, '|') || strchr(nm, '\n') || strchr(nm, '\r')) continue;
        char full[720];
        snprintf(full, sizeof(full), "%s/%s", dir, nm);
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        int wrote = snprintf((char *)dst + pos, cap - pos, "%s|%llu\n", nm, (unsigned long long)st.st_size);
        if (wrote <= 0 || pos + (size_t)wrote >= cap) break;
        pos += (size_t)wrote;
    }
    closedir(dp);
    return (int32_t)pos;
}

static FILE    *g_rd_f = NULL;
static char     g_rd_path[600] = {0};
static uint64_t g_rd_pos = 0;

int32_t bd_win_file_read_chunk(const uint8_t *name, size_t name_len, uint64_t offset, uint8_t *out_buf, size_t out_cap) {
    if (offset == UINT64_MAX) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
        return 0;
    }
    if (!out_buf || out_cap == 0) return -1;
    char full[600];
    if (!resolve_existing_mac_download(name, name_len, full, sizeof(full))) return -1;
    if (!g_rd_f || strcmp(full, g_rd_path) != 0) {
        if (g_rd_f) { fclose(g_rd_f); g_rd_f = NULL; }
        g_rd_f = bd_open_regular_nofollow(full, O_RDONLY, 0, "rb");
        if (!g_rd_f) { g_rd_path[0] = '\0'; return -2; }
        setvbuf(g_rd_f, NULL, _IOFBF, 1024 * 1024);
        strncpy(g_rd_path, full, sizeof(g_rd_path) - 1);
        g_rd_path[sizeof(g_rd_path) - 1] = '\0';
        g_rd_pos = 0;
    }
    if (offset != g_rd_pos) {
        if (fseeko(g_rd_f, (off_t)offset, SEEK_SET) != 0) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; return -3; }
        g_rd_pos = offset;
    }
    size_t rd = fread(out_buf, 1, out_cap, g_rd_f);
    g_rd_pos += rd;
    if (rd < out_cap) { fclose(g_rd_f); g_rd_f = NULL; g_rd_path[0] = '\0'; g_rd_pos = 0; }
    return (int32_t)rd;
}

// ---- Multi-Monitor CoreGraphics Screen Capture ----
int32_t bd_win_monitor_count(void) {
    active_mac_display();
    return g_mac_mon_cnt > 0 ? (int32_t)g_mac_mon_cnt : 1;
}

int32_t bd_win_set_monitor(int32_t idx) {
    active_mac_display();
    if (idx < 0 || (uint32_t)idx >= g_mac_mon_cnt) idx = 0;
    g_mac_mon_idx = idx;
    return g_mac_mon_idx;
}

int32_t bd_win_list_windows(uint8_t *dst, size_t cap) { (void)dst; (void)cap; return -1; }
int32_t bd_win_set_window(const uint8_t *q, size_t q_len) { (void)q; (void)q_len; return -1; }

int32_t bd_win_screen_size(uint32_t *out_w, uint32_t *out_h) {
    bd_mac_watch_parent();
    CGDirectDisplayID d = active_mac_display();
    mac_check_screen_perm();
    if (!g_CGDisplayPixelsWide || !g_CGDisplayPixelsHigh || d == 0) return -1;
    size_t w = g_CGDisplayPixelsWide(d), h = g_CGDisplayPixelsHigh(d);
    if (w == 0 || h == 0) return -1;
    if (out_w) *out_w = (uint32_t)w;
    if (out_h) *out_h = (uint32_t)h;
    return 0;
}

int32_t bd_win_capture_rgba(uint8_t *dst, size_t dst_cap, uint32_t *out_w, uint32_t *out_h) {
    CGDirectDisplayID d = active_mac_display();
    if (!g_CGDisplayCreateImage || !g_CGBitmapContextCreate || !g_CGColorSpaceCreateDeviceRGB || d == 0) return -1;
    uint32_t w = 0, h = 0;
    if (bd_win_screen_size(&w, &h) != 0) return -1;
    size_t need = (size_t)w * (size_t)h * 4u;
    if (out_w) *out_w = w;
    if (out_h) *out_h = h;
    if (!dst || dst_cap < need) return -2;

    CGImageRef img = g_CGDisplayCreateImage(d);
    if (!img) {
        mac_check_screen_perm();
        return -3;
    }
    CGColorSpaceRef cs = g_CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = g_CGBitmapContextCreate(dst, w, h, 8, (size_t)w * 4u, cs, 1u /* kCGImageAlphaPremultipliedLast = RGBA */);
    if (ctx) {
        CGRect rc = { { 0.0, 0.0 }, { (double)w, (double)h } };
        g_CGContextDrawImage(ctx, rc, img);
        g_CGContextRelease(ctx);
    }
    if (cs) g_CGColorSpaceRelease(cs);
    g_CGImageRelease(img);
    return ctx ? (int32_t)need : -4;
}

// ---- CoreGraphics Mouse & Keyboard Injection ----
static double g_mac_cx = 0.0, g_mac_cy = 0.0;
static uint32_t g_mac_btn_mask = 0;
static uint32_t g_mac_last_other_btn = 2u;
static double g_mac_last_click_t = 0.0;
static double g_mac_last_click_x = 0.0, g_mac_last_click_y = 0.0;
static uint8_t g_mac_last_click_btn = 0xFFu;
static int64_t g_mac_click_state = 0;

static double mac_now_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int32_t bd_win_mouse_move(uint16_t x, uint16_t y, uint16_t w, uint16_t h) {
    load_apple_frameworks();
    if (!g_CGEventCreateMouseEvent || !g_CGEventPost || w == 0 || h == 0) return -1;
    CGDirectDisplayID d = active_mac_display();
    double ox = 0.0, oy = 0.0, dw = 0.0, dh = 0.0;
    if (g_CGDisplayBounds && d != 0) {
        CGRect b = g_CGDisplayBounds(d);
        ox = b.origin.x;
        oy = b.origin.y;
        dw = b.size.width;
        dh = b.size.height;
    }
    if (dw <= 0.0 || dh <= 0.0) {
        uint32_t sw = 0, sh = 0;
        if (bd_win_screen_size(&sw, &sh) != 0) return -1;
        dw = (double)sw;
        dh = (double)sh;
    }
    g_mac_cx = ox + ((double)x * dw) / (double)w;
    g_mac_cy = oy + ((double)y * dh) / (double)h;
    CGPoint pt = { g_mac_cx, g_mac_cy };
    uint32_t type = 5u; /* kCGEventMouseMoved */
    uint32_t btn = 0u;
    if ((g_mac_btn_mask & 1u) != 0) {
        type = 6u; /* kCGEventLeftMouseDragged */
        btn = 0u;
    } else if ((g_mac_btn_mask & 2u) != 0) {
        type = 7u; /* kCGEventRightMouseDragged */
        btn = 1u;
    } else if (g_mac_btn_mask != 0) {
        type = 27u; /* kCGEventOtherMouseDragged */
        btn = g_mac_last_other_btn;
    }
    CGEventRef ev = g_CGEventCreateMouseEvent(NULL, type, pt, btn);
    if (!ev) return -2;
    g_CGEventPost(0 /* kCGHIDEventTap */, ev);
    g_CFRelease(ev);
    return 0;
}

int32_t bd_win_mouse_button(uint8_t button, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateMouseEvent || !g_CGEventPost) return -1;
    if (button < 32u) {
        uint32_t bit = 1u << button;
        if (down) g_mac_btn_mask |= bit;
        else g_mac_btn_mask &= ~bit;
    }
    if (button >= 2u && down) g_mac_last_other_btn = (uint32_t)button;
    if (down) {
        double now = mac_now_sec();
        double dx = g_mac_cx - g_mac_last_click_x;
        double dy = g_mac_cy - g_mac_last_click_y;
        if (button == g_mac_last_click_btn && g_mac_click_state > 0 &&
            now > 0.0 && (now - g_mac_last_click_t) <= 0.5 &&
            (dx * dx + dy * dy) <= 25.0) {
            g_mac_click_state++;
        } else {
            g_mac_click_state = 1;
        }
        g_mac_last_click_t = now;
        g_mac_last_click_x = g_mac_cx;
        g_mac_last_click_y = g_mac_cy;
        g_mac_last_click_btn = button;
    }
    uint32_t type = (button == 0) ? (down ? 1u : 2u) : (button == 1 ? (down ? 3u : 4u) : (down ? 25u : 26u));
    CGPoint pt = { g_mac_cx, g_mac_cy };
    CGEventRef ev = g_CGEventCreateMouseEvent(NULL, type, pt, button);
    if (!ev) return -2;
    if (g_CGEventSetIntegerValueField) {
        int64_t cs = (button == g_mac_last_click_btn && g_mac_click_state > 0) ? g_mac_click_state : 1;
        g_CGEventSetIntegerValueField(ev, 1u /* kCGMouseEventClickState */, cs);
    }
    g_CGEventPost(0, ev);
    g_CFRelease(ev);
    return 0;
}

static int32_t mac_scale_wheel(int16_t delta) {
    if (delta == 0) return 0;
    int32_t v = (int32_t)delta / 40;
    if (v == 0) v = (delta > 0) ? 1 : -1;
    if (v > 30) v = 30;
    if (v < -30) v = -30;
    return v;
}

int32_t bd_win_mouse_wheel_xy(int16_t delta_x, int16_t delta_y) {
    load_apple_frameworks();
    if (!g_CGEventCreateScrollWheelEvent || !g_CGEventPost) return -1;
    int32_t wy = mac_scale_wheel(delta_y);
    int32_t wx = mac_scale_wheel(delta_x);
    if (wx == 0 && wy == 0) return 0;
    CGEventRef ev = g_CGEventCreateScrollWheelEvent(NULL, 1u /* kCGScrollEventUnitLine */, 2u, wy, wx);
    if (!ev) return -2;
    g_CGEventPost(0, ev);
    g_CFRelease(ev);
    return 0;
}

int32_t bd_win_mouse_wheel(int16_t delta_y) {
    return bd_win_mouse_wheel_xy(0, delta_y);
}

static uint16_t vk_to_macos_kc(uint16_t vk) {
    static const uint16_t letters[26] = {
        0, 11, 8, 2, 14, 3, 5, 4, 34, 38, 40, 37, 46,
        45, 31, 35, 12, 15, 1, 17, 32, 9, 13, 7, 16, 6
    };
    static const uint16_t digits[10] = { 29, 18, 19, 20, 21, 23, 22, 26, 28, 25 };
    static const uint16_t fkeys[12] = { 122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111 };
    if (vk >= 'A' && vk <= 'Z') return letters[vk - 'A'];
    if (vk >= '0' && vk <= '9') return digits[vk - '0'];
    if (vk >= 0x70 && vk <= 0x7B) return fkeys[vk - 0x70];
    switch (vk) {
        case 0x08: return 51; case 0x09: return 48; case 0x0D: return 36;
        case 0x10: case 0xA0: return 56; case 0xA1: return 60;
        case 0x11: case 0xA2: return 59; case 0xA3: return 62;
        case 0x12: case 0xA4: return 58; case 0xA5: return 61;
        case 0x14: return 57; case 0x1B: return 53; case 0x20: return 49;
        case 0x21: return 116; case 0x22: return 121; case 0x23: return 119; case 0x24: return 115;
        case 0x25: return 123; case 0x26: return 126; case 0x27: return 124; case 0x28: return 125;
        case 0x2D: return 114; case 0x2E: return 117; case 0x5B: return 55; case 0x5C: return 54;
        case 0x5D: return 110; /* VK_APPS -> kVK_ContextualMenu */
        case 0x60: return 82; case 0x61: return 83; case 0x62: return 84; case 0x63: return 85;
        case 0x64: return 86; case 0x65: return 87; case 0x66: return 88; case 0x67: return 89;
        case 0x68: return 91; case 0x69: return 92;
        case 0x6A: return 67; case 0x6B: return 69; case 0x6C: return 76; case 0x6D: return 78;
        case 0x6E: return 65; case 0x6F: return 75;
        case 0x90: return 71; /* Num Lock -> kVK_ANSI_KeypadClear */
        case 0xAD: return 74; case 0xAE: return 73; case 0xAF: return 72;
        case 0xBA: return 41; case 0xBB: return 24; case 0xBC: return 43; case 0xBD: return 27;
        case 0xBE: return 47; case 0xBF: return 44; case 0xC0: return 50; case 0xDB: return 33;
        case 0xDC: return 42; case 0xDD: return 30; case 0xDE: return 39;
        case 0xE2: return 10; /* VK_OEM_102 -> kVK_ISO_Section */
        default: return 0xFFFFu;
    }
}

static int mac_post_media_key(uint16_t vk, uint8_t down) {
    int nx = -1;
    switch (vk) {
        case 0xAD: nx = 7;  break; /* NX_KEYTYPE_MUTE */
        case 0xAE: nx = 1;  break; /* NX_KEYTYPE_SOUND_DOWN */
        case 0xAF: nx = 0;  break; /* NX_KEYTYPE_SOUND_UP */
        case 0xB0: nx = 17; break; /* NX_KEYTYPE_NEXT */
        case 0xB1: nx = 18; break; /* NX_KEYTYPE_PREVIOUS */
        case 0xB3: nx = 16; break; /* NX_KEYTYPE_PLAY */
        default: return -1;
    }
    void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
    if (!lo || !ak) return -1;
    void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
    void *(*fSel)(const char *) = (void *(*)(const char *))dlsym(lo, "sel_registerName");
    void *fSend = dlsym(lo, "objc_msgSend");
    void *(*fPoolPush)(void) = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
    void (*fPoolPop)(void *) = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
    if (!fCls || !fSel || !fSend) return -1;
    void *cls = fCls("NSEvent");
    if (!cls) return -1;
    void *pool = fPoolPush ? fPoolPush() : NULL;
    int rc = -1;
    long state = down ? 0x0A00L : 0x0B00L;
    long data1 = ((long)nx << 16) | state;
    CGPoint zero = { 0.0, 0.0 };
    typedef void *(*pEvOther)(void *, void *, unsigned long, CGPoint, unsigned long, double, long, void *, short, long, long);
    void *ns = ((pEvOther)fSend)(cls, fSel("otherEventWithType:location:modifierFlags:timestamp:windowNumber:context:subtype:data1:data2:"),
                                 14UL /* NSEventTypeSystemDefined */, zero, (unsigned long)state, 0.0, 0L, NULL, (short)8, data1, -1L);
    if (ns) {
        CGEventRef cg = (CGEventRef)((void *(*)(void *, void *))fSend)(ns, fSel("CGEvent"));
        if (cg && g_CGEventPost) { g_CGEventPost(0, cg); rc = 0; }
    }
    if (pool && fPoolPop) fPoolPop(pool);
    return rc;
}

int32_t bd_win_key_event(uint16_t vk, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateKeyboardEvent || !g_CGEventPost) return -1;
    if (vk >= 0xADu && vk <= 0xB3u) {
        if (mac_post_media_key(vk, down) == 0) return 0;
    }
    uint16_t kc = vk_to_macos_kc(vk);
    if (kc == 0xFFFFu) return -1;
    CGEventRef ev = g_CGEventCreateKeyboardEvent(NULL, kc, down ? 1 : 0);
    if (!ev) return -2;
    g_CGEventPost(0, ev);
    g_CFRelease(ev);
    return 0;
}

static uint16_t g_mac_high_surr[2] = { 0, 0 };

static int32_t mac_post_unicode(const uint16_t *units, unsigned long count, uint8_t down) {
    CGEventRef ev = g_CGEventCreateKeyboardEvent(NULL, 0, down ? 1 : 0);
    if (!ev) return -2;
    g_CGEventKeyboardSetUnicodeString(ev, count, units);
    g_CGEventPost(0, ev);
    g_CFRelease(ev);
    return 0;
}

int32_t bd_win_key_unicode(uint16_t utf16, uint8_t down) {
    load_apple_frameworks();
    if (!g_CGEventCreateKeyboardEvent || !g_CGEventKeyboardSetUnicodeString || !g_CGEventPost) return -1;
    int slot = down ? 1 : 0;
    if (utf16 >= 0xD800u && utf16 <= 0xDBFFu) {
        if (g_mac_high_surr[slot] != 0) (void)mac_post_unicode(&g_mac_high_surr[slot], 1, down);
        g_mac_high_surr[slot] = utf16;
        return 0;
    }
    if (utf16 >= 0xDC00u && utf16 <= 0xDFFFu) {
        if (g_mac_high_surr[slot] != 0) {
            uint16_t pair[2] = { g_mac_high_surr[slot], utf16 };
            g_mac_high_surr[slot] = 0;
            return mac_post_unicode(pair, 2, down);
        }
        return mac_post_unicode(&utf16, 1, down);
    }
    if (g_mac_high_surr[slot] != 0) {
        uint16_t lone = g_mac_high_surr[slot];
        g_mac_high_surr[slot] = 0;
        (void)mac_post_unicode(&lone, 1, down);
    }
    return mac_post_unicode(&utf16, 1, down);
}

// ---- macOS Clipboard via direct NSPasteboard UTF-8 (concealed password-manager blocking, adapted from MIT vein) ----
static void *g_pb_send = NULL, *g_pb_cls = NULL, *g_pb_nsstr_cls = NULL;
static void *(*g_pb_sel)(const char *) = NULL;
static void *(*g_pb_pool_push)(void) = NULL;
static void (*g_pb_pool_pop)(void *) = NULL;
static void *g_pb_sel_gp = NULL, *g_pb_sel_cc = NULL;
static int g_pb_init = 0;

static int mac_pb_ensure(void) {
    if (!g_pb_init) {
        g_pb_init = 1;
        void *lo = dlopen("/usr/lib/libobjc.A.dylib", RTLD_LAZY);
        void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_LAZY);
        if (lo && ak) {
            void *(*fCls)(const char *) = (void *(*)(const char *))dlsym(lo, "objc_getClass");
            g_pb_sel = (void *(*)(const char *))dlsym(lo, "sel_registerName");
            g_pb_send = dlsym(lo, "objc_msgSend");
            g_pb_pool_push = (void *(*)(void))dlsym(lo, "objc_autoreleasePoolPush");
            g_pb_pool_pop = (void (*)(void *))dlsym(lo, "objc_autoreleasePoolPop");
            if (fCls && g_pb_sel && g_pb_send) {
                g_pb_cls = fCls("NSPasteboard");
                g_pb_nsstr_cls = fCls("NSString");
                g_pb_sel_gp = g_pb_sel("generalPasteboard");
                g_pb_sel_cc = g_pb_sel("changeCount");
            }
        }
    }
    return (g_pb_cls && g_pb_nsstr_cls && g_pb_sel && g_pb_sel_gp && g_pb_sel_cc && g_pb_send);
}

uint32_t bd_win_clipboard_seq(void) {
    if (!mac_pb_ensure()) return 0u;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    if (!pb) return 0u;
    return (uint32_t)((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel_cc);
}

static int mac_pb_is_concealed(void *pb) {
    void *types = ((void *(*)(void *, void *))g_pb_send)(pb, g_pb_sel("types"));
    if (!types) return 0;
    unsigned long cnt = ((unsigned long (*)(void *, void *))g_pb_send)(types, g_pb_sel("count"));
    for (unsigned long i = 0; i < cnt; i++) {
        void *ns = ((void *(*)(void *, void *, unsigned long))g_pb_send)(types, g_pb_sel("objectAtIndex:"), i);
        const char *u = ns ? ((const char *(*)(void *, void *))g_pb_send)(ns, g_pb_sel("UTF8String")) : NULL;
        if (u && (strcmp(u, "org.nspasteboard.ConcealedType") == 0 || strcmp(u, "org.nspasteboard.TransientType") == 0)) return 1;
    }
    return 0;
}

int32_t bd_win_clipboard_get(uint8_t *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return -1;
    if (!mac_pb_ensure()) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t out = 0;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    if (pb && !mac_pb_is_concealed(pb)) {
        void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.utf8-plain-text");
        void *ns = ptype ? ((void *(*)(void *, void *, void *))g_pb_send)(pb, g_pb_sel("stringForType:"), ptype) : NULL;
        const char *u = ns ? ((const char *(*)(void *, void *))g_pb_send)(ns, g_pb_sel("UTF8String")) : NULL;
        if (u) {
            size_t len = strlen(u);
            if (len > dst_cap) len = dst_cap;
            memcpy(dst, u, len);
            out = (int32_t)len;
        }
    }
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return out;
}

int32_t bd_win_clipboard_set(const uint8_t *src, size_t len) {
    if (!src || !mac_pb_ensure()) return -1;
    void *pool = g_pb_pool_push ? g_pb_pool_push() : NULL;
    int32_t rc = -2;
    void *pb = ((void *(*)(void *, void *))g_pb_send)(g_pb_cls, g_pb_sel_gp);
    void *ptype = ((void *(*)(void *, void *, const char *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("stringWithUTF8String:"), "public.utf8-plain-text");
    void *ns = ((void *(*)(void *, void *))g_pb_send)(g_pb_nsstr_cls, g_pb_sel("alloc"));
    ns = ns ? ((void *(*)(void *, void *, const void *, unsigned long, unsigned long))g_pb_send)(ns, g_pb_sel("initWithBytes:length:encoding:"), src, (unsigned long)len, 4UL /* NSUTF8StringEncoding */) : NULL;
    if (pb && ptype && ns) {
        ((long (*)(void *, void *))g_pb_send)(pb, g_pb_sel("clearContents"));
        uint8_t ok = ((uint8_t (*)(void *, void *, void *, void *))g_pb_send)(pb, g_pb_sel("setString:forType:"), ns, ptype);
        rc = ok ? 0 : -2;
    }
    if (ns) ((void (*)(void *, void *))g_pb_send)(ns, g_pb_sel("release"));
    if (pool && g_pb_pool_pop) g_pb_pool_pop(pool);
    return rc;
}

// ---- Apple Silicon VideoToolbox Hardware H.264 / H.265 / HDR10 Main10 Encoder ----
static VTCompressionSessionRef g_vt_sess = NULL;
static uint32_t g_vt_w = 0, g_vt_h = 0, g_vt_fps = 60, g_vt_bitrate_bps = 0;
static int g_vt_is_hevc = 0;
static uint64_t g_vt_frame = 0;
static uint8_t *g_vt_out = NULL;
static size_t g_vt_out_len = 0, g_vt_out_cap = 0;
static uint32_t g_vt_out_flags = 0;
static uint8_t *g_vt_prev_rgba = NULL;
static size_t g_vt_prev_cap = 0;
static int g_vt_has_prev = 0;

static void vt_emit_cb(void *refcon, void *src_ref, int32_t status, uint32_t info_flags, CMSampleBufferRef sbuf) {
    (void)refcon; (void)src_ref; (void)info_flags;
    if (status != 0 || !sbuf || !g_vt_out || !g_CMGetDataBuf || !g_CMBlockPtr) return;
    size_t pos = 0;
    static const uint8_t sc4[4] = { 0, 0, 0, 1 };

    CMFormatDescriptionRef fmt = g_CMGetFmt ? g_CMGetFmt(sbuf) : NULL;
    if (fmt) {
        for (size_t idx = 0; idx < (g_vt_is_hevc ? 3u : 2u); idx++) {
            const uint8_t *ps = NULL; size_t pslen = 0;
            int32_t r = g_vt_is_hevc
                ? (g_CMHEVCPS ? g_CMHEVCPS(fmt, idx, &ps, &pslen, NULL, NULL) : -1)
                : (g_CMH264PS ? g_CMH264PS(fmt, idx, &ps, &pslen, NULL, NULL) : -1);
            if (r == 0 && ps && pslen > 0 && pos + 4 + pslen <= g_vt_out_cap) {
                memcpy(g_vt_out + pos, sc4, 4); pos += 4;
                memcpy(g_vt_out + pos, ps, pslen); pos += pslen;
            }
        }
    }

    CMBlockBufferRef bb = g_CMGetDataBuf(sbuf);
    if (!bb) return;
    char *dp = NULL; size_t tot = 0;
    if (g_CMBlockPtr(bb, 0, NULL, &tot, &dp) != 0 || !dp) return;
    size_t off = 0;
    while (off + 4 <= tot) {
        uint32_t nlen = ((uint32_t)(uint8_t)dp[off] << 24) | ((uint32_t)(uint8_t)dp[off+1] << 16)
                      | ((uint32_t)(uint8_t)dp[off+2] << 8) | (uint32_t)(uint8_t)dp[off+3];
        off += 4;
        if (off + nlen > tot || pos + 4 + nlen > g_vt_out_cap) break;
        memcpy(g_vt_out + pos, sc4, 4); pos += 4;
        memcpy(g_vt_out + pos, dp + off, nlen);
        uint8_t b0 = (uint8_t)dp[off];
        if (g_vt_is_hevc) {
            uint8_t nt = (b0 >> 1) & 0x3Fu;
            if (nt == 19 || nt == 20 || nt == 21) g_vt_out_flags = 1u;
        } else {
            if ((b0 & 0x1Fu) == 5) g_vt_out_flags = 1u;
        }
        pos += nlen;
        off += nlen;
    }
    g_vt_out_len = pos;
}

void bd_h264_close(void) {
    if (g_vt_sess) {
        if (g_VTInvalidate) g_VTInvalidate(g_vt_sess);
        if (g_CFRelease) g_CFRelease(g_vt_sess);
        g_vt_sess = NULL;
    }
    free(g_vt_prev_rgba);
    g_vt_prev_rgba = NULL;
    g_vt_prev_cap = 0;
    g_vt_has_prev = 0;
    g_vt_w = 0; g_vt_h = 0; g_vt_bitrate_bps = 0; g_vt_is_hevc = 0; g_vt_frame = 0;
}

static int32_t init_vt_encoder(int is_hevc, int is_hdr10, uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) {
    load_apple_frameworks();
    if (!g_VTCreate || !g_VTSetProp || !g_VTEncode || !g_CFStringCreateWithCString) return -1;
    w &= ~1u; h &= ~1u;
    if (w < 64u || h < 64u) return -1;
    bd_h264_close();

    uint32_t fourcc = is_hevc ? 0x68766331u /* 'hvc1' */ : 0x61766331u /* 'avc1' */;
    VTCompressionSessionRef sess = NULL;
    if (g_VTCreate(NULL, (int32_t)w, (int32_t)h, fourcc, NULL, NULL, NULL, vt_emit_cb, NULL, &sess) != 0 || !sess) {
        return -2;
    }
    CFStringRef kRT = g_CFStringCreateWithCString(NULL, "RealTime", 0x08000100u);
    CFStringRef kReord = g_CFStringCreateWithCString(NULL, "AllowFrameReordering", 0x08000100u);
    CFStringRef kBR = g_kVTPropAvgBitRate ? g_kVTPropAvgBitRate : g_CFStringCreateWithCString(NULL, "AverageBitRate", 0x08000100u);
    CFStringRef kProf = g_CFStringCreateWithCString(NULL, "ProfileLevel", 0x08000100u);
    int32_t init_br = (int32_t)(bitrate_bps ? (bitrate_bps > 0x7FFFFFFFu ? 0x7FFFFFFFu : bitrate_bps) : 4000000u);
    if (kRT && g_kCFBooleanTrue) { g_VTSetProp(sess, kRT, g_kCFBooleanTrue); g_CFRelease(kRT); }
    if (kReord && g_kCFBooleanFalse) { g_VTSetProp(sess, kReord, g_kCFBooleanFalse); g_CFRelease(kReord); }
    if (kBR && g_CFNumberCreate) {
        CFNumberRef n = g_CFNumberCreate(NULL, 3 /* kCFNumberSInt32Type */, &init_br);
        if (n) { g_VTSetProp(sess, kBR, n); g_CFRelease(n); }
        if (!g_kVTPropAvgBitRate) g_CFRelease(kBR);
    } else if (kBR && !g_kVTPropAvgBitRate) {
        g_CFRelease(kBR);
    }
    if (kProf && is_hevc && is_hdr10) {
        CFStringRef m10 = g_CFStringCreateWithCString(NULL, "HEVC_Main10_AutoLevel", 0x08000100u);
        if (m10) { g_VTSetProp(sess, kProf, m10); g_CFRelease(m10); }
    }
    if (kProf) g_CFRelease(kProf);
    if (g_VTPrepare) g_VTPrepare(sess);

    g_vt_sess = sess;
    g_vt_w = w; g_vt_h = h; g_vt_fps = fps ? fps : 60u; g_vt_bitrate_bps = (uint32_t)init_br; g_vt_is_hevc = is_hevc; g_vt_frame = 0;
    return 0;
}

int32_t bd_h264_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(0, 0, w, h, fps, bitrate_bps); }
int32_t bd_hevc_init(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(1, 0, w, h, fps, bitrate_bps); }
int32_t bd_hevc_init_hdr(uint32_t w, uint32_t h, uint32_t fps, uint32_t bitrate_bps) { return init_vt_encoder(1, 1, w, h, fps, bitrate_bps); }

int32_t bd_h264_encode_rgba(const uint8_t *rgba, uint32_t src_w, uint32_t src_h, int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    if (out_flags) *out_flags = 0;
    if (!g_vt_sess || !rgba || !out_buf || !g_CVPBCreate || src_w < 64 || src_h < 64 || g_vt_w == 0 || g_vt_h == 0) return -1;
    // Live adaptive bitrate update when target differs by >= 10% (no session restart).
    if (bitrate_bps > 0 && g_VTSetProp && g_CFNumberCreate && g_CFRelease) {
        uint32_t prev = g_vt_bitrate_bps;
        uint32_t diff = (bitrate_bps > prev) ? (bitrate_bps - prev) : (prev - bitrate_bps);
        if (prev == 0 || (uint64_t)diff * 10u >= (uint64_t)prev) {
            CFStringRef kBR = g_kVTPropAvgBitRate;
            int owned = 0;
            if (!kBR && g_CFStringCreateWithCString) {
                kBR = g_CFStringCreateWithCString(NULL, "AverageBitRate", 0x08000100u);
                owned = 1;
            }
            if (kBR) {
                int32_t br = (bitrate_bps > 0x7FFFFFFFu) ? 0x7FFFFFFF : (int32_t)bitrate_bps;
                CFNumberRef n = g_CFNumberCreate(NULL, 3 /* kCFNumberSInt32Type */, &br);
                if (n) {
                    if (g_VTSetProp(g_vt_sess, kBR, n) == 0) g_vt_bitrate_bps = (uint32_t)br;
                    g_CFRelease(n);
                }
                if (owned) g_CFRelease(kBR);
            }
        }
    }
    // Skip encoding when frame is byte-identical to previous frame (0 KB/s idle desktop bandwidth).
    size_t rgba_sz = (size_t)src_w * (size_t)src_h * 4u;
    if (!force_key && g_vt_has_prev && g_vt_prev_rgba && g_vt_prev_cap >= rgba_sz && memcmp(g_vt_prev_rgba, rgba, rgba_sz) == 0) {
        return 0;
    }
    if (rgba_sz > g_vt_prev_cap) {
        uint8_t *nb = (uint8_t *)realloc(g_vt_prev_rgba, rgba_sz);
        if (nb) { g_vt_prev_rgba = nb; g_vt_prev_cap = rgba_sz; }
    }
    if (g_vt_prev_rgba && g_vt_prev_cap >= rgba_sz) {
        memcpy(g_vt_prev_rgba, rgba, rgba_sz);
        g_vt_has_prev = 1;
    }
    CVPixelBufferRef pb = NULL;
    if (g_CVPBCreate(NULL, g_vt_w, g_vt_h, 0x42475241u /* 'BGRA' */, NULL, &pb) != 0 || !pb) return -2;
    g_CVPBLock(pb, 0);
    uint8_t *dst = (uint8_t *)g_CVPBBase(pb);
    size_t bpr = g_CVPBStride(pb);
    if (src_w == g_vt_w && src_h >= g_vt_h && src_h <= g_vt_h + 1) {
        // Exact match or odd height (ignore last row without resampling).
        for (uint32_t y = 0; y < g_vt_h; y++) {
            const uint8_t *s = rgba + (size_t)y * (size_t)src_w * 4u;
            uint8_t *d = dst + (size_t)y * bpr;
            for (uint32_t x = 0; x < g_vt_w; x++) {
                d[x*4] = s[x*4+2]; d[x*4+1] = s[x*4+1]; d[x*4+2] = s[x*4]; d[x*4+3] = 255u;
            }
        }
    } else {
        // Scale Smooth quality (e.g. half-res) or >4K screens down to encoder dimensions.
        for (uint32_t y = 0; y < g_vt_h; y++) {
            uint32_t sy = (uint32_t)(((uint64_t)y * (uint64_t)src_h) / (uint64_t)g_vt_h);
            if (sy >= src_h) sy = src_h - 1;
            const uint8_t *s = rgba + (size_t)sy * (size_t)src_w * 4u;
            uint8_t *d = dst + (size_t)y * bpr;
            for (uint32_t x = 0; x < g_vt_w; x++) {
                uint32_t sx = (uint32_t)(((uint64_t)x * (uint64_t)src_w) / (uint64_t)g_vt_w);
                if (sx >= src_w) sx = src_w - 1;
                d[x*4] = s[sx*4+2]; d[x*4+1] = s[sx*4+1]; d[x*4+2] = s[sx*4]; d[x*4+3] = 255u;
            }
        }
    }
    g_CVPBUnlock(pb, 0);

    CFMutableDictionaryRef fprops = NULL;
    if (force_key && g_CFDictionaryCreateMutable && g_CFStringCreateWithCString && g_kCFBooleanTrue) {
        fprops = g_CFDictionaryCreateMutable(NULL, 1, g_kCFTypeDictionaryKeyCallBacks, g_kCFTypeDictionaryValueCallBacks);
        CFStringRef kFK = g_CFStringCreateWithCString(NULL, "ForceKeyFrame", 0x08000100u);
        if (fprops && kFK) g_CFDictionarySetValue(fprops, kFK, g_kCFBooleanTrue);
        if (kFK) g_CFRelease(kFK);
    }

    g_vt_out = out_buf; g_vt_out_len = 0; g_vt_out_cap = out_cap; g_vt_out_flags = 0;
    CMTime pts = { (int64_t)(g_vt_frame++), (int32_t)g_vt_fps, 1, 0 };
    CMTime dur = { 1, (int32_t)g_vt_fps, 1, 0 };
    int32_t rc = g_VTEncode(g_vt_sess, pb, pts, dur, fprops, NULL, NULL);
    if (rc == 0 && g_VTComplete) {
        CMTime inv = { 0, 0, 0, 0 };
        g_VTComplete(g_vt_sess, inv);
    }
    if (fprops) g_CFRelease(fprops);
    g_CFRelease(pb);
    g_vt_out = NULL;
    if (out_flags) *out_flags = g_vt_out_flags;
    return rc == 0 ? (int32_t)g_vt_out_len : -3;
}

int32_t bd_h264_capture_and_encode(int32_t force_key, uint32_t bitrate_bps, uint8_t *out_buf, size_t out_cap, uint32_t *out_flags) {
    (void)force_key; (void)bitrate_bps; (void)out_buf; (void)out_cap;
    if (out_flags) *out_flags = 0;
    return -99;
}

// ---- Security.framework Native P-256 ECDSA (zero OpenSSL needed on macOS!) ----
static SecKeyRef g_sec_priv = NULL;
static uint8_t g_sec_pub65[65];
static int g_sec_ready = 0;

int32_t bd_p256_init(uint8_t *out_pub65, size_t cap) {
    if (!out_pub65 || cap < 65u) return -1;
    if (g_sec_ready) { memcpy(out_pub65, g_sec_pub65, 65u); return 65; }
    load_apple_frameworks();
    if (!g_SecKeyCreateRandomKey || !g_SecKeyCopyPublicKey || !g_SecKeyCopyExternalRepresentation || !g_CFDictionaryCreateMutable) return -2;
    CFMutableDictionaryRef attrs = g_CFDictionaryCreateMutable(NULL, 2, g_kCFTypeDictionaryKeyCallBacks, g_kCFTypeDictionaryValueCallBacks);
    int32_t bits = 256;
    CFNumberRef nbits = g_CFNumberCreate(NULL, 3, &bits);
    if (!attrs || !nbits) {
        if (nbits) g_CFRelease(nbits);
        if (attrs) g_CFRelease(attrs);
        return -3;
    }
    g_CFDictionarySetValue(attrs, g_kSecAttrKeyType, g_kSecAttrKeyTypeECSECPrimeRandom);
    g_CFDictionarySetValue(attrs, g_kSecAttrKeySizeInBits, nbits);
    SecKeyRef priv = g_SecKeyCreateRandomKey(attrs, NULL);
    g_CFRelease(nbits); g_CFRelease(attrs);
    if (!priv) return -3;
    SecKeyRef pub = g_SecKeyCopyPublicKey(priv);
    if (!pub) { g_CFRelease(priv); return -4; }
    CFDataRef raw = g_SecKeyCopyExternalRepresentation(pub, NULL);
    g_CFRelease(pub);
    if (!raw || g_CFDataGetLength(raw) != 65) {
        if (raw) g_CFRelease(raw);
        g_CFRelease(priv);
        return -5;
    }
    memcpy(g_sec_pub65, g_CFDataGetBytePtr(raw), 65u);
    g_CFRelease(raw);
    g_sec_priv = priv;
    g_sec_ready = 1;
    memcpy(out_pub65, g_sec_pub65, 65u);
    return 65;
}

int32_t bd_p256_sign(const uint8_t *hash32, size_t hash_len, uint8_t *der_out, size_t cap) {
    if (!g_sec_ready || !g_sec_priv || !g_SecKeyCreateSignature || !hash32 || hash_len != 32u || !der_out || cap < 80u) return -1;
    CFDataRef d = g_CFDataCreate(NULL, hash32, 32);
    if (!d) return -2;
    CFDataRef sig = g_SecKeyCreateSignature(g_sec_priv, (CFStringRef)g_kSecKeyAlgorithmECDSASignatureDigestX962SHA256, d, NULL);
    g_CFRelease(d);
    if (!sig) return -3;
    CFIndex slen = g_CFDataGetLength(sig);
    if (slen <= 0 || (size_t)slen > cap) { g_CFRelease(sig); return -4; }
    memcpy(der_out, g_CFDataGetBytePtr(sig), (size_t)slen);
    g_CFRelease(sig);
    return (int32_t)slen;
}

// ---- Non-blocking IPv4 UDP & Wake-on-LAN ----
static int g_udp_fd = -1;

void bd_udp_close(void) {
    if (g_udp_fd >= 0) { close(g_udp_fd); g_udp_fd = -1; }
}

int32_t bd_udp_open(uint16_t port) {
    bd_udp_close();
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -2; }
    socklen_t sl = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) { close(fd); return -3; }
    g_udp_fd = fd;
    return (int32_t)ntohs(sa.sin_port);
}

int32_t bd_udp_send(uint32_t dst_ip_be, uint16_t dst_port, const uint8_t *data, size_t len) {
    if (g_udp_fd < 0 || !data || len == 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = dst_ip_be; sa.sin_port = htons(dst_port);
    ssize_t rc = sendto(g_udp_fd, data, len, 0, (const struct sockaddr *)&sa, sizeof(sa));
    return rc >= 0 ? (int32_t)rc : -1;
}

int32_t bd_udp_recv(uint8_t *dst, size_t cap, uint32_t *out_ip_be, uint16_t *out_port) {
    if (g_udp_fd < 0 || !dst || cap == 0) return -1;
    struct sockaddr_in from; socklen_t flen = sizeof(from);
    ssize_t rc = recvfrom(g_udp_fd, dst, cap, 0, (struct sockaddr *)&from, &flen);
    if (rc < 0) return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
    if (out_ip_be) *out_ip_be = from.sin_addr.s_addr;
    if (out_port) *out_port = ntohs(from.sin_port);
    return (int32_t)rc;
}

int32_t bd_udp_wol(const uint8_t *mac6, uint32_t bcast_ip_be, uint16_t port) {
    if (!mac6) return -1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -2;
    int bcast = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
    uint8_t magic[102];
    memset(magic, 0xFF, 6);
    for (int i = 0; i < 16; i++) memcpy(magic + 6 + i * 6, mac6, 6);
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = bcast_ip_be ? bcast_ip_be : htonl(INADDR_BROADCAST);
    dst.sin_port = htons(port ? port : 9u);
    ssize_t n = sendto(fd, magic, sizeof(magic), 0, (struct sockaddr *)&dst, sizeof(dst));
    close(fd);
    return n == (ssize_t)sizeof(magic) ? 0 : -3;
}

// ---- macOS Display Enumeration, Mode Switching & Auto Screen-Match ----
static CGDisplayModeRef g_mac_orig_mode = NULL;
static CGDirectDisplayID g_mac_orig_dpy = 0;

int32_t bd_display_list(uint8_t *dst, size_t cap) {
    if (!dst || cap < 32u) return -1;
    active_mac_display();
    size_t pos = 0;
    uint32_t cnt = g_mac_mon_cnt > 0 ? g_mac_mon_cnt : 1u;
    for (uint32_t i = 0; i < cnt; i++) {
        CGDirectDisplayID d = g_mac_mon_cnt > 0 ? g_mac_mons[i] : active_mac_display();
        size_t w = g_CGDisplayPixelsWide ? g_CGDisplayPixelsWide(d) : 0;
        size_t h = g_CGDisplayPixelsHigh ? g_CGDisplayPixelsHigh(d) : 0;
        uint32_t hz = 60u;
        if (g_CGDisplayCopyDisplayMode && g_CGDisplayModeGetRefreshRate) {
            CGDisplayModeRef cur = g_CGDisplayCopyDisplayMode(d);
            if (cur) {
                double r = g_CGDisplayModeGetRefreshRate(cur);
                if (r > 0.0) hz = (uint32_t)(r + 0.5);
                if (g_CGDisplayModeRelease) g_CGDisplayModeRelease(cur);
            }
        }
        int n = snprintf((char *)dst + pos, cap - pos, "%u|CGDisplay-%u|%zu|%zu|%u|%d|0|Apple CoreGraphics\n", i, d, w, h, hz, i == 0 ? 1 : 0);
        if (n > 0 && pos + (size_t)n < cap) pos += (size_t)n;
    }
    return (int32_t)pos;
}

int32_t bd_display_set_mode(int32_t mon_idx, uint32_t width, uint32_t height, uint32_t hz) {
    active_mac_display();
    if (!g_CGDisplayCopyAllDisplayModes || !g_CGDisplaySetDisplayMode ||
        !g_CFArrayGetCount || !g_CFArrayGetValueAtIndex ||
        !g_CGDisplayModeGetWidth || !g_CGDisplayModeGetHeight) return -1;
    CGDirectDisplayID d = (mon_idx >= 0 && (uint32_t)mon_idx < g_mac_mon_cnt) ? g_mac_mons[mon_idx] : active_mac_display();
    CFArrayRef modes = g_CGDisplayCopyAllDisplayModes(d, NULL);
    if (!modes) return -2;
    CFIndex n = g_CFArrayGetCount(modes);
    CGDisplayModeRef exact = NULL;
    double best_hz_diff = 1e18;
    for (CFIndex i = 0; i < n; i++) {
        CGDisplayModeRef m = (CGDisplayModeRef)g_CFArrayGetValueAtIndex(modes, i);
        size_t mw = g_CGDisplayModeGetWidth(m), mh = g_CGDisplayModeGetHeight(m);
        if (mw == width && mh == height) {
            double mhz = g_CGDisplayModeGetRefreshRate ? g_CGDisplayModeGetRefreshRate(m) : 0.0;
            double diff = (hz > 0 && mhz > 0.0) ? ((mhz > (double)hz) ? (mhz - (double)hz) : ((double)hz - mhz)) : 0.0;
            if (!exact || diff < best_hz_diff) {
                exact = m;
                best_hz_diff = diff;
            }
        }
    }
    int32_t rc = exact ? g_CGDisplaySetDisplayMode(d, exact, NULL) : -2;
    g_CFRelease(modes);
    return rc == 0 ? 0 : (exact ? -4 : -2);
}

int32_t bd_display_match(int32_t action, int32_t mon_idx, uint32_t req_w, uint32_t req_h) {
    load_apple_frameworks();
    if (action == 0) {
        if (!g_mac_orig_mode || !g_CGDisplaySetDisplayMode) return 0;
        int32_t rc = g_CGDisplaySetDisplayMode(g_mac_orig_dpy, g_mac_orig_mode, NULL);
        if (g_CGDisplayModeRelease) g_CGDisplayModeRelease(g_mac_orig_mode);
        g_mac_orig_mode = NULL;
        return rc == 0 ? 0 : -1;
    }
    CGDirectDisplayID d = (mon_idx >= 0 && (uint32_t)mon_idx < g_mac_mon_cnt) ? g_mac_mons[mon_idx] : active_mac_display();
    if (!g_mac_orig_mode && g_CGDisplayCopyDisplayMode) {
        g_mac_orig_mode = g_CGDisplayCopyDisplayMode(d);
        g_mac_orig_dpy = d;
    }
    return bd_display_set_mode(mon_idx, req_w, req_h, 60u);
}

int32_t bd_display_vdd_manage(int32_t action, uint32_t width, uint32_t height, uint32_t hz) {
    (void)action; (void)width; (void)height; (void)hz;
    return 0;
}

int32_t bd_audio_start(void) { return -1; }
int32_t bd_audio_read_adpcm(uint8_t *dst, size_t cap) { (void)dst; (void)cap; return 0; }
void bd_audio_stop(void) {}
void bd_win_trim_memory(void) {}
int32_t bd_service_manage(int32_t action) { (void)action; return -1; }
int32_t bd_service_run(void) { return -1; }
int32_t bd_send_sas(void) { return -1; }
int32_t bd_term_init(void) {
    bd_mac_watch_parent();
    if (!isatty(STDOUT_FILENO)) return 0;
    if (getenv("NO_COLOR") != NULL) return 0;
    const char *term = getenv("TERM");
    if (term && strcmp(term, "dumb") == 0) return 0;
    return 1;
}
int32_t bd_resolve_ipv4(const uint8_t *host, size_t host_len, uint8_t *out_ip4) {
    if (!host || host_len == 0 || host_len > 253u || !out_ip4) return -1;
    char hbuf[256];
    memcpy(hbuf, host, host_len);
    hbuf[host_len] = '\0';
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, NULL, &hints, &res) != 0 || !res) return -2;
    struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
    memcpy(out_ip4, &sin->sin_addr, 4u);
    freeaddrinfo(res);
    return 0;
}
#endif
