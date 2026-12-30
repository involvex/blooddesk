// BloodDesk Native Linux Desktop GUI — Zero-dependency C11 X11/XWayland darkroom UI.
// Loads libX11.so.6 dynamically at runtime (zero compile-time GTK/Qt/Vulkan/wgpu dependencies!).
// Runs natively on X11 and on every Wayland desktop via XWayland, renders a live scannable QR code,
// supervises the host child cleanly with SIGTERM graceful shutdown, and supports 8 languages.

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define BD_LINUX_CUR_VER "3.4.10"
#define BD_LINUX_REPO    "Dafenxz0/blooddesk"

typedef unsigned long XID;
typedef XID Window;
typedef XID Drawable;
typedef XID Atom;
typedef XID Font;
typedef void *GC;
typedef void Display;

typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; int x, y, width, height, count; } BdExposeEv;
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; Window root, subwindow; unsigned long time; int x, y, x_root, y_root; unsigned int state, button; int same_screen; } BdButtonEv;
typedef struct { int type; unsigned long serial; int send_event; Display *display; Window window; Atom message_type; int format; union { char b[20]; short s[10]; long l[5]; } data; } BdClientMsgEv;
typedef union { int type; BdExposeEv xexpose; BdButtonEv xbutton; BdClientMsgEv xclient; long pad[24]; } BdXEvent;

typedef Display *(*pXOpenDisplay)(const char *);
typedef int (*pXCloseDisplay)(Display *);
typedef int (*pXDefaultScreen)(Display *);
typedef Window (*pXRootWindow)(Display *, int);
typedef int (*pXConnectionNumber)(Display *);
typedef Window (*pXCreateSimpleWindow)(Display *, Window, int, int, unsigned int, unsigned int, unsigned int, unsigned long, unsigned long);
typedef int (*pXStoreName)(Display *, Window, const char *);
typedef int (*pXChangeProperty)(Display *, Window, Atom, Atom, int, int, const unsigned char *, int);
typedef int (*pXSelectInput)(Display *, Window, long);
typedef int (*pXMapWindow)(Display *, Window);
typedef int (*pXFlush)(Display *);
typedef int (*pXPending)(Display *);
typedef int (*pXNextEvent)(Display *, BdXEvent *);
typedef GC (*pXCreateGC)(Display *, Drawable, unsigned long, void *);
typedef int (*pXFreeGC)(Display *, GC);
typedef int (*pXSetForeground)(Display *, GC, unsigned long);
typedef int (*pXFillRectangle)(Display *, Drawable, GC, int, int, unsigned int, unsigned int);
typedef int (*pXDrawRectangle)(Display *, Drawable, GC, int, int, unsigned int, unsigned int);
typedef int (*pXDrawString)(Display *, Drawable, GC, int, int, const char *, int);
typedef int (*pXClearWindow)(Display *, Window);
typedef Atom (*pXInternAtom)(Display *, const char *, int);
typedef int (*pXSetWMProtocols)(Display *, Window, Atom *, int);
typedef void *(*pXLoadQueryFont)(Display *, const char *);
typedef int (*pXSetFont)(Display *, GC, Font);
typedef struct { void *ext_data; Font fid; } BdXFontStruct;

#define BD_EXPOSE_MASK      (1L << 15)
#define BD_BUTTON_MASK      (1L << 2)
#define BD_STRUCT_MASK      (1L << 17)
#define BD_EV_BUTTONPRESS   4
#define BD_EV_EXPOSE        12
#define BD_EV_CLIENTMSG     33

typedef struct {
    const char *code;
    const char *start_lbl;
    const char *stop_lbl;
    const char *open_lbl;
    const char *copy_lbl;
    const char *reveal_lbl;
    const char *hide_lbl;
    const char *id_lbl;
    const char *pin_lbl;
    const char *code_lbl;
    const char *ready_lbl;
    const char *live_lbl;
    const char *copied_lbl;
    const char *qr_hint;
} LangPack;

static void gl_set_title(Display *dpy, Window win, pXStoreName fStoreName,
                         pXChangeProperty fChangeProp, Atom atom_net_wm_name, Atom atom_utf8,
                         const char *utf8) {
    if (!utf8) return;
    char ascii[256];
    size_t o = 0;
    for (size_t i = 0; utf8[i] && o + 4 < sizeof(ascii); ) {
        unsigned char c = (unsigned char)utf8[i];
        if (c == 0xE2 && (unsigned char)utf8[i + 1] == 0x80 && (unsigned char)utf8[i + 2] == 0x94) {
            ascii[o++] = '-';
            i += 3;
        } else if (c == 0xC2 && (unsigned char)utf8[i + 1] == 0xB7) {
            ascii[o++] = '-';
            i += 2;
        } else if (c < 0x80) {
            ascii[o++] = (char)c;
            i++;
        } else {
            i++;
            while (((unsigned char)utf8[i] & 0xC0u) == 0x80u) i++;
            ascii[o++] = '?';
        }
    }
    ascii[o] = '\0';
    if (fStoreName) fStoreName(dpy, win, ascii);
    if (fChangeProp && atom_net_wm_name && atom_utf8) {
        fChangeProp(dpy, win, atom_net_wm_name, atom_utf8, 8, 0 /* PropModeReplace */,
                    (const unsigned char *)utf8, (int)strlen(utf8));
    }
}

static const LangPack LANGS[8] = {
    { "EN", "Start Hosting", "Stop Hosting", "Open Browser", "Copy Link", "Reveal", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "Scan in BloodDesk app" },
    { "ES", "Iniciar Host", "Detener Host", "Abrir Visor", "Copiar Link", "Mostrar", "Ocultar", "ID de Equipo", "PIN de Sesion", "Codigo Pair", "DETENIDO", "ACTIVO", "Copiado!", "Escanea en BloodDesk" },
    { "FR", "Demarrer", "Arreter", "Ouvrir Visu", "Copier Lien", "Voir", "Cacher", "ID Appareil", "PIN Session", "Code Pair", "ARRETE", "EN LIGNE", "Copie!", "Scan app BloodDesk" },
    { "DE", "Host Starten", "Stoppen", "Browser", "Link Kopieren", "Zeigen", "Verstecken", "Geraete-ID", "Sitzungs-PIN", "Pair-Code", "GESTOPPT", "AKTIV", "Kopiert!", "In BloodDesk scannen" },
    { "PT", "Iniciar Host", "Parar Host", "Abrir Visor", "Copiar Link", "Mostrar", "Ocultar", "ID Dispositivo", "PIN Sessao", "Codigo Pair", "PARADO", "ONLINE", "Copiado!", "Escaneie no BloodDesk" },
    { "IT", "Avvia Host", "Ferma Host", "Apri Viewer", "Copia Link", "Mostra", "Nascondi", "ID Dispositivo", "PIN Sessione", "Codice Pair", "FERMO", "ATTIVO", "Copiato!", "Scansiona: BloodDesk" },
    { "JA", "Host Start", "Host Stop", "Open Web", "Copy URL", "Show", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "BloodDesk App QR" },
    { "ZH", "Start Host", "Stop Host", "Open Web", "Copy Link", "Show", "Hide", "Device ID", "Session PIN", "Pair Code", "STOPPED", "LIVE", "Copied!", "BloodDesk App QR" },
};

typedef struct {
    int x, y, w, h;
} Rect;

static int pt_in(Rect r, int px, int py) {
    return px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h;
}

typedef struct {
    pid_t host_pid;
    int   pipe_fd;
    char  ipc_buf[4096];
    size_t ipc_len;
    int   running;
    int   revealed;
    int   lang;
    int   copied_ticks;
    char  dev_id[48];
    char  pin[32];
    char  pair_code[96];
    char  url[160];
    char  last_err[256];
    int   qr_size;
    char  qr_bits[2600];
    volatile int update_avail;
    volatile int update_busy;
    char  update_tag[32];
} GuiState;

static int linux_semver_gt(const char *latest, const char *cur) {
    if (!latest || !cur) return 0;
    if (*latest == 'v' || *latest == 'V') latest++;
    if (*cur == 'v' || *cur == 'V') cur++;
    int lmaj = 0, lmin = 0, lpat = 0, cmaj = 0, cmin = 0, cpat = 0;
    if (sscanf(latest, "%d.%d.%d", &lmaj, &lmin, &lpat) < 2) return 0;
    if (sscanf(cur, "%d.%d.%d", &cmaj, &cmin, &cpat) < 2) return 0;
    if (lmaj != cmaj) return lmaj > cmaj;
    if (lmin != cmin) return lmin > cmin;
    return lpat > cpat;
}

static void *check_update_linux_thread(void *arg) {
    GuiState *st = (GuiState *)arg;
    FILE *p = popen("curl -fsSL --max-time 6 -H 'User-Agent: BloodDesk/3.1.0' https://api.github.com/repos/Dafenxz0/blooddesk/releases/latest 2>/dev/null", "r");
    if (!p) return NULL;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, p);
    pclose(p);
    buf[n] = '\0';
    const char *k = strstr(buf, "\"tag_name\"");
    if (k) {
        const char *q1 = strchr(k + 10, '"');
        if (q1) {
            q1++;
            const char *q2 = strchr(q1, '"');
            if (q2 && q2 > q1 && (size_t)(q2 - q1) < sizeof(st->update_tag)) {
                char tag[32];
                size_t tl = (size_t)(q2 - q1);
                memcpy(tag, q1, tl);
                tag[tl] = '\0';
                int safe = 1;
                for (size_t i = 0; i < tl; i++) {
                    char c = tag[i];
                    if (!((c >= '0' && c <= '9') || c == '.' || c == 'v' || c == 'V')) { safe = 0; break; }
                }
                if (safe && linux_semver_gt(tag, BD_LINUX_CUR_VER)) {
                    snprintf(st->update_tag, sizeof(st->update_tag), "%s", tag);
                    st->update_avail = 1;
                }
            }
        }
    }
    return NULL;
}

static void open_browser_url(const char *url);

static int apply_update_linux_now(GuiState *st, char *self_path, size_t self_cap) {
    if (!st->update_avail || !st->update_tag[0] || !self_path || self_cap < 16) return 0;
    st->update_busy = 1;
    self_path[0] = '\0';
    ssize_t n = readlink("/proc/self/exe", self_path, self_cap - 1);
    if (n <= 0 || (size_t)n + 5 >= self_cap) {
        self_path[0] = '\0';
        char rel[160];
        snprintf(rel, sizeof(rel), "https://github.com/%s/releases/tag/%s", BD_LINUX_REPO, st->update_tag);
        open_browser_url(rel);
        st->update_busy = 0;
        return 0;
    }
    self_path[n] = '\0';
    char tmp[520];
    snprintf(tmp, sizeof(tmp), "%s.new", self_path);
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
        "curl -fsSL --max-time 60 -o '%s' 'https://github.com/%s/releases/download/%s/blooddesk-linux-x86_64' >/dev/null 2>&1",
        tmp, BD_LINUX_REPO, st->update_tag);
    int rc = system(cmd);
    int ok = 0;
    if (rc == 0) {
        FILE *f = fopen(tmp, "rb");
        if (f) {
            uint8_t elf[4] = {0};
            size_t rd = fread(elf, 1, 4, f);
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fclose(f);
            if (rd == 4 && elf[0] == 0x7F && elf[1] == 'E' && elf[2] == 'L' && elf[3] == 'F' && sz >= 400000) {
                chmod(tmp, 0755);
                ok = 1;
            }
        }
    }
    if (ok && rename(tmp, self_path) == 0) {
        return 1;
    }
    unlink(tmp);
    char rel[160];
    snprintf(rel, sizeof(rel), "https://github.com/%s/releases/tag/%s", BD_LINUX_REPO, st->update_tag);
    open_browser_url(rel);
    st->update_busy = 0;
    return 0;
}

static void stop_host_graceful(GuiState *st) {
    if (st->pipe_fd >= 0) { close(st->pipe_fd); st->pipe_fd = -1; }
    if (st->host_pid > 0) {
        // Send SIGTERM first so host releases held keys/mouse and trims cleanly (never immediate SIGKILL!).
        kill(st->host_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 30; i++) {
            pid_t r = waitpid(st->host_pid, &status, WNOHANG);
            if (r == st->host_pid || r < 0) { st->host_pid = 0; break; }
            usleep(50000);
        }
        if (st->host_pid > 0) {
            kill(st->host_pid, SIGKILL);
            waitpid(st->host_pid, &status, 0);
            st->host_pid = 0;
        }
    }
    st->running = 0;
}

static int start_host_child(GuiState *st) {
    if (st->host_pid > 0) return 0;
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t orig_ppid = getpid();
    pid_t pid = fork();
    if (pid < 0) { close(fds[0]); close(fds[1]); return -1; }
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != orig_ppid) _exit(0);
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) { dup2(devnull, STDIN_FILENO); close(devnull); }
        close(fds[1]);
        char exe[512] = {0};
        ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
        if (n <= 0) strcpy(exe, "blooddesk");
        char *argv[] = { exe, "host", "--gui-ipc", "--fps", "60", NULL };
        execv(exe, argv);
        _exit(127);
    }
    close(fds[1]);
    int fl = fcntl(fds[0], F_GETFL, 0);
    if (fl >= 0) fcntl(fds[0], F_SETFL, fl | O_NONBLOCK);
    st->host_pid = pid;
    st->pipe_fd = fds[0];
    st->ipc_len = 0;
    st->ipc_buf[0] = '\0';
    st->last_err[0] = '\0';
    st->running = 1;
    return 0;
}

static void extract_kv(const char *line, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof(pat), "|%s=", key);
    const char *p = strstr(line, pat);
    if (!p) return;
    p += strlen(pat);
    size_t i = 0;
    while (p[i] && p[i] != '|' && p[i] != '\r' && p[i] != '\n' && i + 1 < cap) {
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
}

static void update_last_err(const char *line, char *out, size_t cap) {
    if (!line || !out || cap == 0) return;
    while (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\n') line++;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r' || line[len - 1] == '\n')) len--;
    if (len == 0 || (len >= 8 && strncmp(line, "BDK_GUI|", 8) == 0)) return;
    if (len >= cap) len = cap - 1;
    memcpy(out, line, len);
    out[len] = '\0';
}

static void drain_host_pipe(GuiState *st) {
    if (st->pipe_fd < 0) return;
    char tmp[512];
    for (;;) {
        ssize_t n = read(st->pipe_fd, tmp, sizeof(tmp));
        if (n > 0) {
            size_t cp = (size_t)n;
            if (st->ipc_len + cp >= sizeof(st->ipc_buf)) {
                st->ipc_buf[st->ipc_len] = '\0';
                update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                st->ipc_len = 0;
            }
            memcpy(st->ipc_buf + st->ipc_len, tmp, cp);
            st->ipc_len += cp;
            st->ipc_buf[st->ipc_len] = '\0';
            while (st->ipc_len > 0) {
                char *nl = (char *)memchr(st->ipc_buf, '\n', st->ipc_len);
                if (!nl) break;
                size_t lsz = (size_t)(nl - st->ipc_buf);
                *nl = '\0';
                char *hit = strstr(st->ipc_buf, "BDK_GUI|");
                if (hit) {
                    extract_kv(hit, "id", st->dev_id, sizeof(st->dev_id));
                    extract_kv(hit, "pin", st->pin, sizeof(st->pin));
                    extract_kv(hit, "code", st->pair_code, sizeof(st->pair_code));
                    extract_kv(hit, "url", st->url, sizeof(st->url));
                    char qr_raw[2620] = {0};
                    extract_kv(hit, "qr", qr_raw, sizeof(qr_raw));
                    char *colon = strchr(qr_raw, ':');
                    if (colon) {
                        *colon = '\0';
                        int sz = atoi(qr_raw);
                        if (sz >= 21 && sz <= 49) {
                            st->qr_size = sz;
                            strncpy(st->qr_bits, colon + 1, sizeof(st->qr_bits) - 1);
                            st->qr_bits[sizeof(st->qr_bits) - 1] = '\0';
                        }
                    }
                } else {
                    update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                }
                size_t consumed = lsz + 1;
                memmove(st->ipc_buf, st->ipc_buf + consumed, st->ipc_len - consumed);
                st->ipc_len -= consumed;
                st->ipc_buf[st->ipc_len] = '\0';
            }
            continue;
        }
        if (n == 0) {
            if (st->ipc_len > 0) {
                st->ipc_buf[st->ipc_len] = '\0';
                update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                st->ipc_len = 0;
            }
            close(st->pipe_fd);
            st->pipe_fd = -1;
            break;
        }
        if (errno == EINTR) continue;
        break;
    }
}

static void poll_host_ipc(GuiState *st) {
    drain_host_pipe(st);
    if (st->host_pid > 0) {
        int status = 0;
        pid_t r = waitpid(st->host_pid, &status, WNOHANG);
        if (r == st->host_pid) {
            drain_host_pipe(st);
            if (st->ipc_len > 0) {
                st->ipc_buf[st->ipc_len] = '\0';
                update_last_err(st->ipc_buf, st->last_err, sizeof(st->last_err));
                st->ipc_len = 0;
            }
            if (st->pipe_fd >= 0) { close(st->pipe_fd); st->pipe_fd = -1; }
            if (!st->last_err[0]) {
                if (WIFEXITED(status)) snprintf(st->last_err, sizeof(st->last_err), "Host exited (code %d)", WEXITSTATUS(status));
                else if (WIFSIGNALED(status)) snprintf(st->last_err, sizeof(st->last_err), "Host killed (signal %d)", WTERMSIG(status));
            }
            st->host_pid = 0;
            st->running = 0;
        }
    }
}

static void open_browser_url(const char *url) {
    if (!url || !url[0]) return;
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        char *argv[] = { "xdg-open", (char *)url, NULL };
        execvp("xdg-open", argv);
        _exit(127);
    }
}

static void copy_text_linux(const char *txt) {
    if (!txt || !txt[0]) return;
    FILE *p = popen("wl-copy 2>/dev/null || xclip -i -selection clipboard 2>/dev/null || xsel -bi 2>/dev/null", "w");
    if (p) {
        fwrite(txt, 1, strlen(txt), p);
        pclose(p);
    }
}

int32_t bd_linux_gui_run(int32_t auto_wan) {
    (void)auto_wan;
    void *lib = dlopen("libX11.so.6", RTLD_LAZY);
    if (!lib) return -1;

    pXOpenDisplay fOpen = (pXOpenDisplay)dlsym(lib, "XOpenDisplay");
    pXCloseDisplay fClose = (pXCloseDisplay)dlsym(lib, "XCloseDisplay");
    pXDefaultScreen fDefScr = (pXDefaultScreen)dlsym(lib, "XDefaultScreen");
    pXRootWindow fRoot = (pXRootWindow)dlsym(lib, "XRootWindow");
    pXConnectionNumber fConn = (pXConnectionNumber)dlsym(lib, "XConnectionNumber");
    pXCreateSimpleWindow fCreateWin = (pXCreateSimpleWindow)dlsym(lib, "XCreateSimpleWindow");
    pXStoreName fStoreName = (pXStoreName)dlsym(lib, "XStoreName");
    pXChangeProperty fChangeProp = (pXChangeProperty)dlsym(lib, "XChangeProperty");
    pXSelectInput fSelectInput = (pXSelectInput)dlsym(lib, "XSelectInput");
    pXMapWindow fMapWin = (pXMapWindow)dlsym(lib, "XMapWindow");
    pXFlush fFlush = (pXFlush)dlsym(lib, "XFlush");
    pXPending fPending = (pXPending)dlsym(lib, "XPending");
    pXNextEvent fNextEv = (pXNextEvent)dlsym(lib, "XNextEvent");
    pXCreateGC fCreateGC = (pXCreateGC)dlsym(lib, "XCreateGC");
    pXFreeGC fFreeGC = (pXFreeGC)dlsym(lib, "XFreeGC");
    pXSetForeground fSetFg = (pXSetForeground)dlsym(lib, "XSetForeground");
    pXFillRectangle fFillRect = (pXFillRectangle)dlsym(lib, "XFillRectangle");
    pXDrawRectangle fDrawRect = (pXDrawRectangle)dlsym(lib, "XDrawRectangle");
    pXDrawString fDrawStr = (pXDrawString)dlsym(lib, "XDrawString");
    pXInternAtom fIntern = (pXInternAtom)dlsym(lib, "XInternAtom");
    pXSetWMProtocols fWMProto = (pXSetWMProtocols)dlsym(lib, "XSetWMProtocols");
    pXLoadQueryFont fLoadQueryFont = (pXLoadQueryFont)dlsym(lib, "XLoadQueryFont");
    pXSetFont fSetFont = (pXSetFont)dlsym(lib, "XSetFont");

    if (!fOpen || !fCreateWin || !fCreateGC || !fFillRect || !fDrawStr) return -1;

    Display *dpy = fOpen(NULL);
    if (!dpy) return -1;

    const int W = 740, H = 440;
    int scr = fDefScr(dpy);
    Window root = fRoot(dpy, scr);
    Window win = fCreateWin(dpy, root, 120, 120, (unsigned int)W, (unsigned int)H, 0, 0x09090Bul, 0x09090Bul);
    Atom wm_del = fIntern ? fIntern(dpy, "WM_DELETE_WINDOW", 0) : 0;
    Atom atom_net_wm_name = fIntern ? fIntern(dpy, "_NET_WM_NAME", 0) : 0;
    Atom atom_utf8 = fIntern ? fIntern(dpy, "UTF8_STRING", 0) : 0;
    char win_title[128];
    snprintf(win_title, sizeof(win_title), "BloodDesk v%s — Linux Desktop Host", BD_LINUX_CUR_VER);
    gl_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, win_title);
    fSelectInput(dpy, win, BD_EXPOSE_MASK | BD_BUTTON_MASK | BD_STRUCT_MASK);
    if (wm_del && fWMProto) fWMProto(dpy, win, &wm_del, 1);

    GC gc = fCreateGC(dpy, win, 0, NULL);
    if (fLoadQueryFont && fSetFont) {
        // XLoadQueryFont returns NULL safely (no async BadName XError) if a font is missing on minimal Xvfb/XWayland.
        BdXFontStruct *fs = (BdXFontStruct *)fLoadQueryFont(dpy, "9x15bold");
        if (!fs) fs = (BdXFontStruct *)fLoadQueryFont(dpy, "fixed");
        if (fs && fs->fid) fSetFont(dpy, gc, fs->fid);
    }
    fMapWin(dpy, win);
    fFlush(dpy);

    GuiState st;
    memset(&st, 0, sizeof(st));
    st.pipe_fd = -1;
    strcpy(st.dev_id, "--- --- ---");
    strcpy(st.pin, "------");
    strcpy(st.pair_code, "Click Start Hosting");
    strcpy(st.url, "http://127.0.0.1:21118");

    const char *autotest = getenv("BLOODDESK_GUI_AUTOTEST");
    int is_autotest = (autotest && autotest[0] == '1');
    if (!is_autotest) {
        start_host_child(&st);
        pthread_t utid;
        if (pthread_create(&utid, NULL, check_update_linux_thread, &st) == 0) {
            pthread_detach(utid);
        }
    }

    const Rect btn_update = { W - 216, 18, 130, 28 };
    const Rect btn_lang   = { W - 76, 18, 52, 28 };
    const Rect btn_toggle = { 28, 354, 176, 42 };
    const Rect btn_open   = { 216, 354, 134, 42 };
    const Rect btn_copy   = { 362, 354, 114, 42 };
    const Rect btn_reveal = { 376, 174, 86, 26 };

    int xfd = fConn(dpy);
    int alive = 1;
    int ticks = 0;

    while (alive) {
        poll_host_ipc(&st);
        if (st.copied_ticks > 0) st.copied_ticks--;

        // Draw Obsidian Darkroom UI
        const LangPack *L = &LANGS[st.lang & 7];
        fSetFg(dpy, gc, 0x09090Bul); fFillRect(dpy, win, gc, 0, 0, (unsigned int)W, (unsigned int)H);

        // Header bar + crimson drop emblem
        fSetFg(dpy, gc, 0xD9143Aul); fFillRect(dpy, win, gc, 28, 20, 12, 24);
        fSetFg(dpy, gc, 0xFF3358ul); fFillRect(dpy, win, gc, 40, 24, 6, 16);
        static const char bd_hdr_title[] = "BloodDesk v" BD_LINUX_CUR_VER;
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 58, 37, bd_hdr_title, (int)(sizeof(bd_hdr_title) - 1));

        // Live status badge
        fSetFg(dpy, gc, st.running ? 0x163826ul : 0x26141Aul);
        fFillRect(dpy, win, gc, 210, 19, 86, 26);
        fSetFg(dpy, gc, st.running ? 0x22C55Eul : 0xD9143Aul);
        fDrawRect(dpy, win, gc, 210, 19, 86, 26);
        const char *st_txt = st.running ? L->live_lbl : L->ready_lbl;
        fDrawStr(dpy, win, gc, 224, 37, st_txt, (int)strlen(st_txt));

        // Optional 1-click crimson Update button when a newer GitHub Release exists
        if (st.update_avail && st.update_tag[0]) {
            char ulbl[40];
            snprintf(ulbl, sizeof(ulbl), st.update_busy ? "Updating..." : "Update %s", st.update_tag);
            fSetFg(dpy, gc, 0xD9143Aul); fFillRect(dpy, win, gc, btn_update.x, btn_update.y, (unsigned int)btn_update.w, (unsigned int)btn_update.h);
            fSetFg(dpy, gc, 0xFF3358ul); fDrawRect(dpy, win, gc, btn_update.x, btn_update.y, (unsigned int)btn_update.w, (unsigned int)btn_update.h);
            fSetFg(dpy, gc, 0xFFFFFFul); fDrawStr(dpy, win, gc, btn_update.x + 12, btn_update.y + 19, ulbl, (int)strlen(ulbl));
        }

        // Language switch pill
        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_lang.x, btn_lang.y, (unsigned int)btn_lang.w, (unsigned int)btn_lang.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_lang.x, btn_lang.y, (unsigned int)btn_lang.w, (unsigned int)btn_lang.h);
        fSetFg(dpy, gc, 0xE2E4ECul); fDrawStr(dpy, win, gc, btn_lang.x + 15, btn_lang.y + 19, L->code, (int)strlen(L->code));

        // Top hairline
        fSetFg(dpy, gc, 0x20212Aul); fFillRect(dpy, win, gc, 28, 60, (unsigned int)(W - 56), 1);

        // Left info cards (Device ID, PIN, Pair Code / URL)
        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 78, 448, 72);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 78, 448, 72);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 102, L->id_lbl, (int)strlen(L->id_lbl));
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 132, st.dev_id, (int)strlen(st.dev_id));

        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 162, 448, 72);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 162, 448, 72);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 186, L->pin_lbl, (int)strlen(L->pin_lbl));
        const char *pin_show = st.revealed ? st.pin : "******";
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 216, pin_show, (int)strlen(pin_show));
        fSetFg(dpy, gc, 0x1C1D24ul); fFillRect(dpy, win, gc, btn_reveal.x, btn_reveal.y, (unsigned int)btn_reveal.w, (unsigned int)btn_reveal.h);
        fSetFg(dpy, gc, 0x323442ul); fDrawRect(dpy, win, gc, btn_reveal.x, btn_reveal.y, (unsigned int)btn_reveal.w, (unsigned int)btn_reveal.h);
        const char *rv_lbl = st.revealed ? L->hide_lbl : L->reveal_lbl;
        fSetFg(dpy, gc, 0xD4D7E1ul); fDrawStr(dpy, win, gc, btn_reveal.x + 12, btn_reveal.y + 18, rv_lbl, (int)strlen(rv_lbl));

        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 28, 246, 448, 88);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 28, 246, 448, 88);
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, 44, 270, L->code_lbl, (int)strlen(L->code_lbl));
        if (!st.running && st.last_err[0]) {
            fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 296, "Host stopped", 12);
            size_t elen = strlen(st.last_err);
            if (elen > 46) elen = 46;
            fSetFg(dpy, gc, 0xFF6B81ul); fDrawStr(dpy, win, gc, 44, 320, st.last_err, (int)elen);
        } else {
            fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, 44, 296, st.pair_code, (int)strlen(st.pair_code));
            fSetFg(dpy, gc, 0x9CA3AFul); fDrawStr(dpy, win, gc, 44, 320, st.url, (int)strlen(st.url));
        }

        // Right QR Card
        fSetFg(dpy, gc, 0x121216ul); fFillRect(dpy, win, gc, 496, 78, 216, 256);
        fSetFg(dpy, gc, 0x24242Cul); fDrawRect(dpy, win, gc, 496, 78, 216, 256);
        fSetFg(dpy, gc, 0xF4F4F6ul); fFillRect(dpy, win, gc, 514, 96, 180, 180);
        if (st.qr_size >= 21 && st.qr_bits[0]) {
            int qn = st.qr_size;
            int cell = 160 / qn;
            if (cell < 3) cell = 3;
            int total_px = cell * qn;
            int ox = 514 + (180 - total_px) / 2;
            int oy = 96 + (180 - total_px) / 2;
            fSetFg(dpy, gc, 0x09090Bul);
            for (int y = 0; y < qn; y++) {
                for (int x = 0; x < qn; x++) {
                    if (st.qr_bits[y * qn + x] == '1') {
                        fFillRect(dpy, win, gc, ox + x * cell, oy + y * cell, (unsigned int)cell, (unsigned int)cell);
                    }
                }
            }
        }
        int qhlen = (int)strlen(L->qr_hint);
        int qhx = 496 + (216 - qhlen * 9) / 2;
        if (qhx < 502) qhx = 502;
        fSetFg(dpy, gc, 0x8F94A3ul); fDrawStr(dpy, win, gc, qhx, 304, L->qr_hint, qhlen);

        // Action Buttons
        fSetFg(dpy, gc, st.running ? 0x22232Cul : 0xD9143Aul);
        fFillRect(dpy, win, gc, btn_toggle.x, btn_toggle.y, (unsigned int)btn_toggle.w, (unsigned int)btn_toggle.h);
        fSetFg(dpy, gc, st.running ? 0xD9143Aul : 0xFF3358ul);
        fDrawRect(dpy, win, gc, btn_toggle.x, btn_toggle.y, (unsigned int)btn_toggle.w, (unsigned int)btn_toggle.h);
        const char *tog_lbl = st.running ? L->stop_lbl : L->start_lbl;
        fSetFg(dpy, gc, 0xFFFFFFul); fDrawStr(dpy, win, gc, btn_toggle.x + 24, btn_toggle.y + 26, tog_lbl, (int)strlen(tog_lbl));

        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_open.x, btn_open.y, (unsigned int)btn_open.w, (unsigned int)btn_open.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_open.x, btn_open.y, (unsigned int)btn_open.w, (unsigned int)btn_open.h);
        fSetFg(dpy, gc, 0xF5F6FAul); fDrawStr(dpy, win, gc, btn_open.x + 14, btn_open.y + 26, L->open_lbl, (int)strlen(L->open_lbl));

        fSetFg(dpy, gc, 0x16171Dul); fFillRect(dpy, win, gc, btn_copy.x, btn_copy.y, (unsigned int)btn_copy.w, (unsigned int)btn_copy.h);
        fSetFg(dpy, gc, 0x2C2D38ul); fDrawRect(dpy, win, gc, btn_copy.x, btn_copy.y, (unsigned int)btn_copy.w, (unsigned int)btn_copy.h);
        const char *cp_lbl = st.copied_ticks > 0 ? L->copied_lbl : L->copy_lbl;
        fSetFg(dpy, gc, st.copied_ticks > 0 ? 0x22C55Eul : 0xF5F6FAul);
        fDrawStr(dpy, win, gc, btn_copy.x + 14, btn_copy.y + 26, cp_lbl, (int)strlen(cp_lbl));

        fFlush(dpy);

        if (is_autotest && ++ticks >= 3) break;

        // Wait up to 80 ms for X11 event or IPC pipe readiness
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(xfd, &rfds);
        int maxfd = xfd;
        if (st.pipe_fd >= 0) {
            FD_SET(st.pipe_fd, &rfds);
            if (st.pipe_fd > maxfd) maxfd = st.pipe_fd;
        }
        struct timeval tv = { 0, 80000 };
        select(maxfd + 1, &rfds, NULL, NULL, &tv);

        while (fPending(dpy) > 0) {
            BdXEvent ev;
            fNextEv(dpy, &ev);
            if (ev.type == BD_EV_CLIENTMSG && wm_del && (Atom)ev.xclient.data.l[0] == wm_del) {
                alive = 0;
            } else if (ev.type == BD_EV_BUTTONPRESS && ev.xbutton.button == 1) {
                int px = ev.xbutton.x, py = ev.xbutton.y;
                if (pt_in(btn_lang, px, py)) {
                    st.lang = (st.lang + 1) & 7;
                } else if (st.update_avail && !st.update_busy && pt_in(btn_update, px, py)) {
                    char self_path[512] = {0};
                    if (apply_update_linux_now(&st, self_path, sizeof(self_path))) {
                        stop_host_graceful(&st);
                        if (fFreeGC) fFreeGC(dpy, gc);
                        if (fClose) fClose(dpy);
                        if (self_path[0]) {
                            char *rargv[] = { self_path, "ui", NULL };
                            execv(self_path, rargv);
                        }
                        return 0;
                    }
                } else if (pt_in(btn_reveal, px, py)) {
                    st.revealed = !st.revealed;
                } else if (pt_in(btn_toggle, px, py)) {
                    if (st.running) { stop_host_graceful(&st); st.last_err[0] = '\0'; }
                    else start_host_child(&st);
                } else if (pt_in(btn_open, px, py) && st.running) {
                    open_browser_url(st.url);
                } else if (pt_in(btn_copy, px, py)) {
                    copy_text_linux(st.url);
                    st.copied_ticks = 18;
                }
            }
        }
    }

    stop_host_graceful(&st);
    if (fFreeGC) fFreeGC(dpy, gc);
    if (fClose) fClose(dpy);
    return 0;
}
#endif
