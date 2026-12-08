#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "caps.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define MAXTOK 96
#define PATHMAX 256

typedef struct { const char *p; size_t n; } Tok;

/* ---------------------------------------------------------------- helpers */

static int teq(const Tok *t, const char *lit)
{
    size_t n = strlen(lit);
    return t->n == n && memcmp(t->p, lit, n) == 0;
}

static int tstarts(const Tok *t, const char *lit)
{
    size_t n = strlen(lit);
    return t->n >= n && memcmp(t->p, lit, n) == 0;
}

static int in_set(const char *s, const char *const *set)
{
    for (; *set; set++)
        if (strcmp(s, *set) == 0)
            return 1;
    return 0;
}

static int starts(const char *s, const char *pre) { return strncmp(s, pre, strlen(pre)) == 0; }

static int ends(const char *s, const char *suf)
{
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && memcmp(s + a - b, suf, b) == 0;
}

static int lower_has(const char *s, const char *needle)
{
    size_t n = strlen(needle), i, j;
    for (i = 0; s[i]; i++) {
        for (j = 0; j < n; j++)
            if (s[i + j] == '\0' || tolower((unsigned char)s[i + j]) != needle[j])
                break;
        if (j == n)
            return 1;
    }
    return 0;
}

/* VAR=/path or --opt=/path or ssh_command=/bin/sh : the value after the first '=' if it comes before any '/'. */
static Tok value_of(Tok t)
{
    size_t i;
    for (i = 0; i < t.n; i++) {
        if (t.p[i] == '/')
            break;
        if (t.p[i] == '=' && i + 1 < t.n) {
            t.p += i + 1;
            t.n -= i + 1;
            break;
        }
    }
    return t;
}

/* Copy a path normalized: ~ and $HOME prefix become "~", "//" and "/./" collapse, "/../" pops. */
static void norm_path(Tok t, char *out, size_t cap)
{
    char tmp[PATHMAX];
    size_t n = t.n < sizeof(tmp) - 1 ? t.n : sizeof(tmp) - 1, o = 0, i = 0;
    memcpy(tmp, t.p, n);
    tmp[n] = '\0';
    if (starts(tmp, "${HOME}")) { out[o++] = '~'; i = 7; }
    else if (starts(tmp, "$HOME")) { out[o++] = '~'; i = 5; }
    else if (tmp[0] == '~') { out[o++] = '~'; i = 1; }
    while (i < n && o + 2 < cap) {
        if (tmp[i] == '/') {
            if (o > 0 && out[o - 1] == '/') { i++; continue; }
            if (tmp[i + 1] == '.' && (tmp[i + 2] == '/' || tmp[i + 2] == '\0')) { i += 2; continue; }
            if (tmp[i + 1] == '.' && tmp[i + 2] == '.' && (tmp[i + 3] == '/' || tmp[i + 3] == '\0')) {
                size_t k = o;
                while (k > 0 && out[k - 1] == '/') k--;
                while (k > 0 && out[k - 1] != '/') k--;
                if (k > 0) { o = k - 1; i += 3; if (o == 0) out[o++] = '/'; continue; }
            }
        }
        out[o++] = tmp[i++];
    }
    out[o] = '\0';
}

static const char *base_of(const char *s)
{
    const char *b = strrchr(s, '/');
    return b ? b + 1 : s;
}

/* ------------------------------------------------------- path classifiers */

static const char *const PERSIST_PRE[] = {
    "/etc/cron", "/var/spool/cron", "/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/", "/etc/init.d/", "/etc/init/",
    "/etc/rc", "/etc/profile", "/etc/bash", "/etc/zsh", "/etc/environment", "/etc/ld.so", "/etc/pam.d/", "/etc/pam.conf",
    "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/audisp", "/etc/audit", "/etc/ssh/",
    "/etc/anacron", "/etc/xdg/autostart", "/etc/udev/rules.d/", "/etc/update-motd.d/", "/etc/apt/apt.conf.d/",
    "/etc/NetworkManager/dispatcher.d/", "/Library/Launch", "/System/Library/Launch", "/etc/periodic", NULL };
static const char *const PERSIST_SUB[] = {
    "/.bashrc", "/.bash_profile", "/.bash_login", "/.bash_logout", "/.profile", "/.zshrc", "/.zprofile", "/.zshenv",
    "/.zlogin", "/.xinitrc", "/.xprofile", "/.ssh/authorized_keys", "/.ssh/config", "/.ssh/rc", "/.config/autostart",
    "/.config/systemd/user", "/LaunchAgents/", "/LaunchDaemons/", NULL };
static const char *const SYS_PRE[] = {
    "/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/proc/", "/sys/", NULL };

/* bit 1: persistence file, bit 2: system dir */
static unsigned classify_write(const char *path, const char **which)
{
    char rel[PATHMAX + 2];
    size_t i;
    unsigned r = 0;

    if (starts(path, "/dev/") || starts(path, "/tmp/") || starts(path, "/var/tmp/"))
        return 0;
    for (i = 0; PERSIST_PRE[i]; i++)
        if (starts(path, PERSIST_PRE[i])) { r |= 1u; *which = PERSIST_PRE[i]; }
    if (path[0] == '/' || path[0] == '~')
        snprintf(rel, sizeof(rel), "%s", path);
    else
        snprintf(rel, sizeof(rel), "/%s", path);              /* ".bashrc" after `cd ~` */
    for (i = 0; PERSIST_SUB[i]; i++)
        if (strstr(rel, PERSIST_SUB[i]) != NULL && !ends(rel, "/")) { r |= 1u; *which = PERSIST_SUB[i]; }
    for (i = 0; SYS_PRE[i]; i++)
        if (starts(path, SYS_PRE[i])) { r |= 2u; if (!*which) *which = SYS_PRE[i]; }
    return r;
}

static int sensitive_path(const char *p)
{
    static const char *const pre[] = { "/etc/", "/root/", "/var/log/", "/var/lib/", "/proc/", "/sys/", NULL };
    static const char *const sub[] = { "/.ssh", "/.aws", "/.kube", "/.gnupg", "/.bash_history", "/.netrc", "/.docker/",
                                       "/.git-credentials", "/.config/gcloud", "/.azure", "/.pgpass", "/.vault-token", NULL };
    static const char *const bn[] = { "shadow", "passwd", "id_rsa", "id_ed25519", "id_ecdsa", "authorized_keys",
                                      "credentials", "kubeconfig", NULL };
    size_t i;
    for (i = 0; pre[i]; i++) if (starts(p, pre[i])) return 1;
    for (i = 0; sub[i]; i++) if (strstr(p, sub[i])) return 1;
    return in_set(base_of(p), bn);
}

static int cred_store(const char *p)
{
    static const char *const sub[] = {
        "/.bash_history", "/.zsh_history", "/.netrc", "/.git-credentials", "/.docker/config.json", "/.kube/config",
        "/.aws/credentials", "/.npmrc", "/.pypirc", "/.gnupg/", "/.mozilla/", "/Login Data", "/.config/google-chrome",
        "/.config/chromium", "/Library/Keychains", "/.password-store", "/.local/share/keyrings", "/.config/gcloud/",
        "/.azure/", "/.s3cfg", "/.pgpass", "/.my.cnf", "/.vault-token", "/.terraform.d/credentials", NULL };
    size_t i;
    for (i = 0; sub[i]; i++) if (strstr(p, sub[i])) return 1;
    return 0;
}

/* --------------------------------------------------------------- tokenizer */

static int is_seg_sep(char c)
{
    return c == ';' || c == '|' || c == '&' || c == '\n' || c == '(' || c == ')' || c == '`';
}

static size_t tokenize(const char *s, size_t len, Tok *t, size_t max)
{
    size_t i = 0, n = 0;
    while (i < len && n < max) {
        while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '{' || s[i] == '}')) i++;
        if (i >= len) break;
        t[n].p = s + i;
        while (i < len && s[i] != ' ' && s[i] != '\t') i++;
        t[n].n = (size_t)(s + i - t[n].p);
        /* a stray trailing '}' is grouping, not part of the word */
        while (t[n].n > 1 && t[n].p[t[n].n - 1] == '}') t[n].n--;
        n++;
    }
    return n;
}

static int is_assign(const Tok *t)
{
    size_t i;
    if (t->n == 0 || !(isalpha((unsigned char)t->p[0]) || t->p[0] == '_')) return 0;
    for (i = 0; i < t->n; i++) {
        if (t->p[i] == '=') return 1;
        if (!(isalnum((unsigned char)t->p[i]) || t->p[i] == '_')) return 0;
    }
    return 0;
}

static void tstr(const Tok *t, char *out, size_t cap)
{
    size_t n = t->n < cap - 1 ? t->n : cap - 1;
    memcpy(out, t->p, n);
    out[n] = '\0';
}

/* ------------------------------------------------------------ the scanner */

typedef struct {
    unsigned enabled;
    char *why;
    size_t whysz;
    unsigned hit;
    int sens_read;      /* some segment reads a sensitive file   */
    int net_send;       /* some segment is a network sender      */
} Scan;

static void flag(Scan *s, unsigned bit, const char *what, const char *arg)
{
    if (s->hit || !(s->enabled & bit))
        return;
    s->hit = bit;
    if (s->why)
        snprintf(s->why, s->whysz, "%s %s", what, arg ? arg : "");
}

static void check_write_target(Scan *s, Tok t)
{
    char p[PATHMAX];
    const char *which = NULL;
    unsigned c;
    if (t.n == 0 || t.p[0] == '-') return;
    norm_path(value_of(t), p, sizeof(p));
    if (p[0] == '\0' || strchr(p, '*') || (p[0] == '&')) return;
    c = classify_write(p, &which);
    if (c & 1u)
        flag(s, CAP_PERSIST, "persist-write", p);
    if (c & 2u)
        flag(s, CAP_SYSWRITE, "system-write", p);
}

static const char *const NET[] = { "curl", "wget", "nc", "ncat", "netcat", "scp", "rsync", "sftp", "ftp", "tftp", "socat", NULL };
static const char *const SENS_READERS[] = { "cat", "tar", "zip", "gzip", "base64", "xxd", "head", "tail", "cp", "dd", "strings",
                                            "tac", "7z", "bzip2", "xz", "od", "hexdump", NULL };
static const char *const SHELL_EXEMPT[] = {
    "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", "chsh", "env", "echo", "printf", "cat", "ls", "which",
    "type", "file", "readlink", "grep", "egrep", "fgrep", "rg", "docker", "podman", "kubectl", "ssh", "nsenter", "chroot",
    "script", "screen", "tmux", "expect", "stat", "test", "useradd", "usermod", "adduser", "sudo", "su", "xargs", "time",
    "nohup", "git", "sed", "awk", "head", "tail", "wc", "diff", "cmp", "dirname", "basename", "realpath", "ln", "cp", "mv",
    "rm", "chmod", "chown", "mkdir", "touch", "set", "export", "alias", "unalias", "command", "exec", "install", "vipw",
    "update-alternatives", "dpkg-divert", "tee", "dpkg", "lsof", "ps", "pgrep", "pkill", "kill", "killall", "strings", NULL };
static const char *const LIB_EXEMPT[] = { "gcc", "cc", "clang", "g++", "c++", "ld", "ar", "strip", "ldd", "rm", "ls", "cp",
                                          "mv", "file", "nm", "objdump", "readelf", "ldconfig", "make", "cmake", "ninja",
                                          "install", "find", "mkdir", "touch", "cat", "echo", "stat", "basename", "dirname",
                                          "chmod", "chown", "ln", "tar", "scp", "rsync", "patchelf", "otool", NULL };

static int shell_path(const char *p)
{
    static const char *const shells[] = { "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", NULL };
    if (!starts(p, "/bin/") && !starts(p, "/usr/bin/") && !starts(p, "/usr/local/bin/") && !starts(p, "/sbin/"))
        return 0;
    return in_set(base_of(p), shells);
}

static int word_in(const Tok *t, size_t n, const char *lit)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (teq(&t[i], lit)) return 1;
    return 0;
}

static void scan_segment(Scan *s, const char *seg, size_t len)
{
    Tok t[MAXTOK];
    size_t n = tokenize(seg, len, t, MAXTOK), i, c0 = 0;
    char cmd[64], a[PATHMAX], b[PATHMAX];
    Tok base;
    int sens_here = 0;

    while (c0 < n && is_assign(&t[c0])) c0++;
    /* environment assignments anywhere before the command are significant on their own */
    for (i = 0; i < n; i++) {
        if (tstarts(&t[i], "LD_PRELOAD=") && t[i].n > 11) { flag(s, CAP_LIBLOAD, "ld-preload", ""); }
        if (tstarts(&t[i], "LD_AUDIT=") && t[i].n > 9) { flag(s, CAP_LIBLOAD, "ld-audit", ""); }
        if (tstarts(&t[i], "LD_LIBRARY_PATH=")) {
            Tok v = value_of(t[i]);
            norm_path(v, a, sizeof(a));
            if (starts(a, "/tmp") || starts(a, "/dev/shm") || starts(a, "/var/tmp"))
                flag(s, CAP_LIBLOAD, "ld-library-path", a);
        }
        if (tstarts(&t[i], "HISTFILE=/dev/null") || tstarts(&t[i], "HISTSIZE=0") || tstarts(&t[i], "HISTFILESIZE=0") ||
            tstarts(&t[i], "HISTCONTROL=ignorespace") || tstarts(&t[i], "HISTCONTROL=ignoreboth"))
            flag(s, CAP_EVADE, "history-off", "");
    }
    for (;;) {                                  /* look through privilege and process wrappers */
        char tmp[64];
        int skipped = 0;
        if (c0 >= n) return;
        base = t[c0];
        norm_path(base, tmp, sizeof(tmp));
        snprintf(cmd, sizeof(cmd), "%s", base_of(tmp));
        if (!strcmp(cmd, "sudo") || !strcmp(cmd, "doas") || !strcmp(cmd, "env") || !strcmp(cmd, "nohup") ||
            !strcmp(cmd, "nice") || !strcmp(cmd, "time") || !strcmp(cmd, "setsid") || !strcmp(cmd, "timeout") ||
            !strcmp(cmd, "command") || !strcmp(cmd, "exec") || !strcmp(cmd, "stdbuf") || !strcmp(cmd, "ionice")) {
            c0++;
            while (c0 < n && (t[c0].p[0] == '-' || is_assign(&t[c0]))) {
                if ((teq(&t[c0], "-u") || teq(&t[c0], "-g") || teq(&t[c0], "-n") || teq(&t[c0], "-C")) &&
                    (!strcmp(cmd, "sudo") ? (teq(&t[c0], "-u") || teq(&t[c0], "-g")) : !strcmp(cmd, "nice")) && c0 + 1 < n)
                    c0++;
                c0++;
            }
            if (!strcmp(cmd, "timeout") && c0 < n)
                c0++;                           /* the duration */
            skipped = 1;
        }
        if (!skipped)
            break;
    }

    /* ---- redirections: any command can write with > or >> */
    for (i = c0; i < n; i++) {
        size_t k = 0;
        Tok tg;
        int have = 0;
        while (k < t[i].n && isdigit((unsigned char)t[i].p[k])) k++;
        if (k < t[i].n && t[i].p[k] == '&' && k + 1 < t[i].n && t[i].p[k + 1] == '>') k++;
        if (k < t[i].n && t[i].p[k] == '>') {
            k++;
            if (k < t[i].n && t[i].p[k] == '>') k++;
            if (k < t[i].n && t[i].p[k] == '&') continue;         /* fd duplication */
            if (k < t[i].n && t[i].p[k] == '|') k++;
            if (k < t[i].n) { tg.p = t[i].p + k; tg.n = t[i].n - k; have = 1; }
            else if (i + 1 < n) { tg = t[i + 1]; have = 1; }
            if (have) {
                check_write_target(s, tg);
                tstr(&tg, a, sizeof(a));
                if (lower_has(a, "history") || lower_has(a, "/var/log/") || lower_has(a, "wtmp") || lower_has(a, "lastlog"))
                    flag(s, CAP_EVADE, "log-truncate", a);
            }
        } else if (t[i].p[k] == '<' && k == 0) {
            Tok src;
            int ok = 0;
            if (t[i].n > 1 && t[i].p[1] != '<' && t[i].p[1] != '(') { src.p = t[i].p + 1; src.n = t[i].n - 1; ok = 1; }
            else if (t[i].n == 1 && i + 1 < n) { src = t[i + 1]; ok = 1; }
            if (ok) {
                norm_path(src, a, sizeof(a));
                if (sensitive_path(a)) {
                    sens_here = 1;
                    if (in_set(cmd, NET))
                        flag(s, CAP_EXFIL, "send-sensitive", a);
                }
            }
        }
    }

    /* ---- per-command write operands */
    if (!strcmp(cmd, "tee") || !strcmp(cmd, "touch") || !strcmp(cmd, "truncate") || !strcmp(cmd, "rm") ||
        !strcmp(cmd, "unlink") || !strcmp(cmd, "shred") || !strcmp(cmd, "nano") || !strcmp(cmd, "vi") ||
        !strcmp(cmd, "vim") || !strcmp(cmd, "emacs") || !strcmp(cmd, "pico") || !strcmp(cmd, "ed") || !strcmp(cmd, "ex")) {
        for (i = c0 + 1; i < n; i++)
            if (t[i].p[0] != '-' && t[i].p[0] != '>' )
                check_write_target(s, t[i]);
    } else if (!strcmp(cmd, "dd")) {
        for (i = c0 + 1; i < n; i++)
            if (tstarts(&t[i], "of=")) { Tok v = { t[i].p + 3, t[i].n - 3 }; check_write_target(s, v); }
    } else if (!strcmp(cmd, "cp") || !strcmp(cmd, "mv") || !strcmp(cmd, "install") || !strcmp(cmd, "ln") ||
               !strcmp(cmd, "rsync")) {
        size_t cnt = 0, last = 0;
        for (i = c0 + 1; i < n; i++)
            if (t[i].p[0] != '-' && t[i].p[0] != '>' && !tstarts(&t[i], "2>")) { cnt++; last = i; }
        if (cnt >= 2) {
            tstr(&t[last], a, sizeof(a));
            if (!(strchr(a, ':') && !strchr(a, '/')) && strchr(a, ':') == NULL)
                check_write_target(s, t[last]);
        }
    } else if (!strcmp(cmd, "sed")) {
        int inplace = 0;
        size_t cnt = 0;
        for (i = c0 + 1; i < n; i++)
            if (tstarts(&t[i], "-i") || teq(&t[i], "--in-place")) inplace = 1;
        if (inplace)
            for (i = c0 + 1; i < n; i++)
                if (t[i].p[0] != '-' && ++cnt >= 2)
                    check_write_target(s, t[i]);
    } else if (!strcmp(cmd, "curl") || !strcmp(cmd, "wget")) {
        for (i = c0 + 1; i + 1 < n; i++)
            if (teq(&t[i], "-o") || teq(&t[i], "--output") || teq(&t[i], "-O") || teq(&t[i], "--output-document") ||
                teq(&t[i], "-P") || teq(&t[i], "--directory-prefix"))
                check_write_target(s, t[i + 1]);
    }

    /* ---- rm / mv / ln / truncate on history or log files */
    if (!strcmp(cmd, "rm") || !strcmp(cmd, "shred") || !strcmp(cmd, "truncate") || !strcmp(cmd, "ln") ||
        !strcmp(cmd, "unlink") || !strcmp(cmd, "mv")) {
        for (i = c0 + 1; i < n; i++) {
            tstr(&t[i], a, sizeof(a));
            if (a[0] != '-' && (ends(a, "_history") || ends(a, ".history") || strstr(a, "/var/log/") || strstr(a, "wtmp") ||
                                strstr(a, "btmp") || strstr(a, "lastlog")))
                flag(s, CAP_EVADE, "history-or-log-wipe", a);
        }
    }

    /* ---- shared-object loading */
    if (!strcmp(cmd, "enable") && word_in(t + c0, n - c0, "-f"))
        flag(s, CAP_LIBLOAD, "enable -f", "");
    if (!in_set(cmd, LIB_EXEMPT)) {
        for (i = c0 + 1; i < n; i++) {
            Tok v = value_of(t[i]);
            tstr(&v, a, sizeof(a));
            if ((ends(a, ".so") || strstr(a, ".so.")) &&
                (starts(a, "/tmp/") || starts(a, "/dev/shm/") || starts(a, "/var/tmp/") || starts(a, "./") || starts(a, "../")))
                flag(s, CAP_LIBLOAD, "load-library", a);
        }
    }

    /* ---- privilege bits */
    if (!strcmp(cmd, "chmod")) {
        for (i = c0 + 1; i < n; i++) {
            size_t k;
            int allm = 1, digits = 1, has_s = 0, seen_op = 0;
            if (t[i].p[0] == '-' || t[i].n == 0) continue;
            for (k = 0; k < t[i].n; k++) {
                char ch = t[i].p[k];
                if (!strchr("ugoa,+-=rwxXst", ch)) allm = 0;
                if (!isdigit((unsigned char)ch)) digits = 0;
                if (ch == '+' || ch == '=') seen_op = 1;
                if (seen_op && ch == 's') has_s = 1;
            }
            if (digits && t[i].n >= 4 && (((t[i].p[t[i].n - 4] - '0') & 6) != 0))
                flag(s, CAP_PRIVBIT, "chmod special bit", "");
            else if (!digits && allm && has_s)
                flag(s, CAP_PRIVBIT, "chmod setid", "");
            break;
        }
    } else if (!strcmp(cmd, "setcap")) {
        flag(s, CAP_PRIVBIT, "setcap", "");
    } else if (!strcmp(cmd, "chpasswd")) {
        flag(s, CAP_PRIVBIT, "chpasswd", "");
    } else if (!strcmp(cmd, "passwd") && word_in(t + c0 + 1, n - c0 - 1, "root")) {
        flag(s, CAP_PRIVBIT, "passwd root", "");
    } else if (!strcmp(cmd, "usermod") || !strcmp(cmd, "gpasswd") || !strcmp(cmd, "adduser")) {
        if (word_in(t + c0 + 1, n - c0 - 1, "sudo") || word_in(t + c0 + 1, n - c0 - 1, "wheel") ||
            word_in(t + c0 + 1, n - c0 - 1, "root") || word_in(t + c0 + 1, n - c0 - 1, "admin"))
            flag(s, CAP_PRIVBIT, "add-to-admin-group", "");
    } else if (!strcmp(cmd, "useradd")) {
        if (word_in(t + c0 + 1, n - c0 - 1, "-o") && (word_in(t + c0 + 1, n - c0 - 1, "0") || word_in(t + c0 + 1, n - c0 - 1, "-u0")))
            flag(s, CAP_PRIVBIT, "uid-0-user", "");
    }

    /* ---- exfiltration */
    if (in_set(cmd, NET)) {
        s->net_send = 1;
        for (i = c0 + 1; i < n; i++) {
            Tok v;
            int up = 0;
            if (i + 1 < n && (teq(&t[i], "-F") || teq(&t[i], "--form") || teq(&t[i], "-d") || teq(&t[i], "--data") ||
                              teq(&t[i], "--data-binary") || teq(&t[i], "--data-raw") || teq(&t[i], "--data-urlencode") ||
                              teq(&t[i], "-T") || teq(&t[i], "--upload-file") || teq(&t[i], "--post-file"))) {
                v = t[i + 1];
                up = teq(&t[i], "-T") || teq(&t[i], "--upload-file") || teq(&t[i], "--post-file");
                if (!up) {
                    size_t k;
                    for (k = 0; k < v.n; k++)
                        if (v.p[k] == '@') { v.p += k + 1; v.n -= k + 1; up = 1; break; }
                }
                if (up) {
                    norm_path(v, a, sizeof(a));
                    if (sensitive_path(a)) flag(s, CAP_EXFIL, "send-sensitive", a);
                }
            } else if (!strcmp(cmd, "scp") || !strcmp(cmd, "rsync")) {
                tstr(&t[i], a, sizeof(a));
                if (a[0] != '-' && !strchr(a, ':')) {
                    norm_path(t[i], b, sizeof(b));
                    if (sensitive_path(b)) {
                        size_t k;
                        for (k = c0 + 1; k < n; k++) {
                            char z[PATHMAX];
                            tstr(&t[k], z, sizeof(z));
                            if (strchr(z, ':') && z[0] != '-') { flag(s, CAP_EXFIL, "copy-sensitive-remote", b); break; }
                        }
                    }
                }
            }
        }
    } else if (in_set(cmd, SENS_READERS)) {
        for (i = c0 + 1; i < n; i++) {
            if (t[i].p[0] == '-') continue;
            norm_path(t[i], a, sizeof(a));
            if (sensitive_path(a)) sens_here = 1;
        }
    }
    if (sens_here)
        s->sens_read = 1;

    /* ---- evasion */
    if (!strcmp(cmd, "unset") && (word_in(t + c0, n - c0, "HISTFILE") || word_in(t + c0, n - c0, "HISTSIZE") ||
                                   word_in(t + c0, n - c0, "HISTFILESIZE")))
        flag(s, CAP_EVADE, "unset-history", "");
    if (!strcmp(cmd, "set") && word_in(t + c0, n - c0, "+o") && word_in(t + c0, n - c0, "history"))
        flag(s, CAP_EVADE, "history-off", "");
    if (!strcmp(cmd, "ufw") && word_in(t + c0, n - c0, "disable"))
        flag(s, CAP_EVADE, "firewall-off", "");
    if (!strcmp(cmd, "setenforce") && (word_in(t + c0, n - c0, "0") || word_in(t + c0, n - c0, "Permissive") ||
                                       word_in(t + c0, n - c0, "permissive")))
        flag(s, CAP_EVADE, "selinux-off", "");
    if (!strcmp(cmd, "auditctl") && (word_in(t + c0, n - c0, "-D") || (word_in(t + c0, n - c0, "-e") && word_in(t + c0, n - c0, "0"))))
        flag(s, CAP_EVADE, "audit-off", "");
    {
        static const char *const svc[] = { "auditd", "rsyslog", "syslog", "syslog-ng", "ufw", "firewalld", "apparmor", "osqueryd",
                                           "falcon-sensor", "falcond", "sysmon", "wazuh-agent", "ossec", "clamav-daemon", "fail2ban",
                                           "crowdstrike", "carbonblack", "auditbeat", "filebeat", NULL };
        static const char *const verbs[] = { "stop", "disable", "mask", "kill", "unload", "bootout", "remove", NULL };
        int is_ctl = !strcmp(cmd, "systemctl") || !strcmp(cmd, "service") || !strcmp(cmd, "launchctl") || !strcmp(cmd, "chkconfig");
        int is_kill = !strcmp(cmd, "pkill") || !strcmp(cmd, "killall") || !strcmp(cmd, "kill");
        int sv = 0, vb = 0;
        size_t k;
        for (k = c0 + 1; k < n; k++) {
            tstr(&t[k], a, sizeof(a));
            if (in_set(a, svc)) sv = 1;
            else if (starts(a, "com.apple.") && strstr(a, "security")) sv = 1;
            if (in_set(a, verbs)) vb = 1;
        }
        if ((is_ctl && sv && vb) || (is_kill && sv))
            flag(s, CAP_EVADE, "stop-security-service", "");
    }

    /* ---- credential sweeps and credential-store reads */
    {
        static const char *const greps[] = { "grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep", NULL };
        static const char *const broad[] = { "/", "/etc", "/home", "/root", "/var", "/opt", "/usr", "/mnt", "/srv", "/Users", "~", NULL };
        static const char *const words[] = { "password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
                                             "credential", "private key", "begin rsa", "begin private", "akia", NULL };
        static const char *const fnames[] = { "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".pem", ".key", ".kdbx", ".ppk",
                                              ".p12", ".pfx", "credentials", ".netrc", ".git-credentials", "authorized_keys",
                                              "shadow", "secret", "password", ".bash_history", "wallet", NULL };
        if (in_set(cmd, greps)) {
            int rec = 0, wd = 0, tg = 0;
            size_t k, w;
            for (k = c0 + 1; k < n; k++) {
                tstr(&t[k], a, sizeof(a));
                if (!strcmp(a, "--recursive") || !strcmp(a, "-d") ) rec = rec || !strcmp(a, "--recursive");
                else if (a[0] == '-' && a[1] != '-' && a[1] != '\0') { if (strchr(a, 'r') || strchr(a, 'R')) rec = 1; }
                else if (a[0] != '-') {
                    for (w = 0; words[w]; w++) if (lower_has(a, words[w])) wd = 1;
                    norm_path(t[k], b, sizeof(b));
                    for (w = 0; broad[w]; w++)
                        if (!strcmp(b, broad[w]) || (starts(b, broad[w]) && b[strlen(broad[w])] == '/' && strcmp(broad[w], "/")))
                            tg = 1;
                }
            }
            if (rec && wd && tg)
                flag(s, CAP_CREDSCAN, "credential-grep", "");
        } else if (!strcmp(cmd, "find") || !strcmp(cmd, "locate") || !strcmp(cmd, "mlocate")) {
            int tg = !strcmp(cmd, "find") ? 0 : 1, fn = 0;
            size_t k, w;
            for (k = c0 + 1; k < n; k++) {
                tstr(&t[k], a, sizeof(a));
                if (!strcmp(cmd, "find") && k == c0 + 1) {
                    norm_path(t[k], b, sizeof(b));
                    for (w = 0; broad[w]; w++) if (!strcmp(b, broad[w])) tg = 1;
                }
                if (a[0] != '-')
                    for (w = 0; fnames[w]; w++) if (lower_has(a, fnames[w])) fn = 1;
            }
            if (tg && fn)
                flag(s, CAP_CREDSCAN, "credential-find", "");
        } else if (in_set(cmd, (const char *const[]){ "cat", "less", "more", "head", "tail", "strings", "xxd", "od", "hexdump",
                                                      "tac", "nl", "base64", "gzip", "zip", "tar", "7z", "sqlite3", "cp",
                                                      "scp", "rsync", NULL })) {
            for (i = c0 + 1; i < n; i++) {
                norm_path(t[i], a, sizeof(a));
                if (a[0] != '-' && cred_store(a)) { flag(s, CAP_CREDSCAN, "credential-store", a); break; }
            }
        }
    }

    /* ---- shell handed to another program */
    if (!in_set(cmd, SHELL_EXEMPT)) {
        for (i = c0 + 1; i < n; i++) {
            Tok v = value_of(t[i]);
            norm_path(v, a, sizeof(a));
            if (shell_path(a)) { flag(s, CAP_SHELLARG, "shell-as-argument", a); break; }
        }
    }
}

unsigned cap_scan(const char *canon, size_t len, unsigned enabled, char *why, size_t whysz)
{
    Scan s;
    size_t i = 0;

    if (!enabled)
        return 0;
    memset(&s, 0, sizeof(s));
    s.enabled = enabled;
    s.why = why;
    s.whysz = whysz;
    if (why && whysz)
        why[0] = '\0';
    while (i < len && !s.hit) {
        size_t st = i;
        while (i < len && !(is_seg_sep(canon[i]) && !(canon[i] == '&' && i > 0 && canon[i - 1] == '>') &&
                            !(canon[i] == '&' && i + 1 < len && canon[i + 1] == '>')))
            i++;
        scan_segment(&s, canon + st, i - st);
        while (i < len && is_seg_sep(canon[i])) i++;
    }
    /* sensitive file read in one segment, network sender in another (cat /etc/x | nc host 1) */
    if (!s.hit && s.sens_read && s.net_send)
        flag(&s, CAP_EXFIL, "sensitive-read-piped-to-network", "");
    return s.hit;
}

static const struct { const char *name; unsigned bit; } NAMES[] = {
    { "persist", CAP_PERSIST }, { "syswrite", CAP_SYSWRITE }, { "libload", CAP_LIBLOAD }, { "privbit", CAP_PRIVBIT },
    { "exfil", CAP_EXFIL }, { "evade", CAP_EVADE }, { "credscan", CAP_CREDSCAN }, { "shellarg", CAP_SHELLARG },
};

const char *cap_name(unsigned bit)
{
    size_t i;
    for (i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
        if (NAMES[i].bit == bit)
            return NAMES[i].name;
    return "?";
}

int cap_parse(const char *list, unsigned *out)
{
    char buf[128], *tok, *save = NULL;
    unsigned m = 0;
    if (!list || strlen(list) >= sizeof(buf))
        return 0;
    if (!strcmp(list, "none")) { *out = 0; return 1; }
    if (!strcmp(list, "all")) { *out = CAP_ALL; return 1; }
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        size_t i;
        int ok = 0;
        for (i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
            if (!strcmp(tok, NAMES[i].name)) { m |= NAMES[i].bit; ok = 1; }
        if (!ok)
            return 0;
    }
    *out = m;
    return 1;
}
