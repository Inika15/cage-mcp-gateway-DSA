#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "allowlist.h"

#include "common.h"
#include "ring_buffer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { char text[ALLOWLIST_ENTRY_MAX]; size_t len; } Entry;

struct Allowlist {
    Entry  *e;
    size_t  n, cap;
};

bool cage_mode_parse(const char *s, CageMode *out)
{
    if (!s) return false;
    if (strcmp(s, "blocklist") == 0) { *out = CAGE_MODE_BLOCKLIST; return true; }
    if (strcmp(s, "allowlist") == 0) { *out = CAGE_MODE_ALLOWLIST; return true; }
    if (strcmp(s, "hybrid") == 0)    { *out = CAGE_MODE_HYBRID;    return true; }
    return false;
}

const char *cage_mode_name(CageMode m)
{
    return m == CAGE_MODE_ALLOWLIST ? "allowlist" : m == CAGE_MODE_HYBRID ? "hybrid" : "blocklist";
}

Allowlist *allowlist_create(void)
{
    return calloc(1, sizeof(Allowlist));
}

void allowlist_destroy(Allowlist *a)
{
    if (!a) return;
    free(a->e);
    free(a);
}

static int is_blank(char c) { return c == ' ' || c == '\t'; }

bool allowlist_add(Allowlist *a, const char *prefix)
{
    size_t l;
    Entry *e;
    if (!a || !prefix) return false;
    while (is_blank(*prefix)) prefix++;
    l = strlen(prefix);
    while (l > 0 && (is_blank(prefix[l - 1]) || prefix[l - 1] == '\n' || prefix[l - 1] == '\r')) l--;
    if (l == 0 || l >= ALLOWLIST_ENTRY_MAX)
        return false;
    if (a->n == a->cap) {
        size_t nc = a->cap ? a->cap * 2 : 16;
        Entry *t = realloc(a->e, nc * sizeof(*t));
        if (!t) return false;
        a->e = t;
        a->cap = nc;
    }
    e = &a->e[a->n++];
    memcpy(e->text, prefix, l);
    e->text[l] = '\0';
    e->len = l;
    return true;
}

size_t allowlist_count(const Allowlist *a)
{
    return a ? a->n : 0;
}

bool allowlist_load_file(Allowlist *a, const char *path, size_t *added)
{
    FILE *f;
    char line[512];
    unsigned ln = 0;
    if (!a || !path || !(f = fopen(path, "r")))
        return false;
    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        ln++;
        if (strchr(line, '\n') == NULL && !feof(f)) {
            int ch;
            while ((ch = fgetc(f)) != EOF && ch != '\n') { }
            fprintf(stderr, "allowlist: %s:%u: line too long, skipped\n", path, ln);
            continue;
        }
        while (is_blank(*p)) p++;
        if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r')
            continue;
        if (!allowlist_add(a, p)) {
            fprintf(stderr, "allowlist: %s:%u: entry skipped\n", path, ln);
            continue;
        }
        if (added) (*added)++;
    }
    fclose(f);
    return true;
}

/* ------------------------------------------------------------- matching */

static bool entry_matches(const Entry *e, const char *seg, size_t ls)
{
    return ls >= e->len && memcmp(seg, e->text, e->len) == 0 && (ls == e->len || is_blank(seg[e->len]));
}

static bool segment_approved(const Allowlist *a, const char *seg, size_t ls)
{
    size_t i;
    if (memchr(seg, '<', ls) || memchr(seg, '>', ls))
        return false;
    for (i = 0; i < a->n; i++)
        if (seg[0] == a->e[i].text[0] && entry_matches(&a->e[i], seg, ls))
            return true;
    return false;
}

static bool is_sep(char c)
{
    return c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r' || c == '`' || c == '(' || c == ')';
}

static const char *const BENIGN_REDIR[] = { "2>&1", "2>/dev/null", ">/dev/null", "2> /dev/null", "> /dev/null", NULL };

bool allowlist_approves(const Allowlist *a, const char *cmd, size_t len, char *bad, size_t bad_cap)
{
    char buf[MAX_PAYLOAD_LEN];
    size_t i = 0, o = 0, segs = 0;

    if (bad && bad_cap) bad[0] = '\0';
    if (!a || !cmd || len >= sizeof(buf))
        return false;

    /* drop harmless redirections so their '&' / '>' do not split or reject */
    while (i < len) {
        const char *const *r;
        size_t k = 0;
        for (r = BENIGN_REDIR; *r; r++) {
            size_t rl = strlen(*r);
            if (len - i >= rl && memcmp(cmd + i, *r, rl) == 0) { k = rl; break; }
        }
        if (k) { i += k; if (o && !is_blank(buf[o - 1])) buf[o++] = ' '; continue; }
        buf[o++] = cmd[i++];
    }
    buf[o] = '\0';

    i = 0;
    while (i < o) {
        size_t s, e;
        while (i < o && is_sep(buf[i])) i++;
        s = i;
        while (i < o && !is_sep(buf[i])) i++;
        e = i;
        while (s < e && is_blank(buf[s])) s++;
        while (e > s && is_blank(buf[e - 1])) e--;
        /* "{ cmd; }" is a command group: the grouping words are not commands, the inner command still is checked */
        while (e - s >= 2 && buf[s] == '{' && is_blank(buf[s + 1])) {
            s += 2;
            while (s < e && is_blank(buf[s])) s++;
        }
        while (e - s >= 1 && buf[e - 1] == '}' && (e - s == 1 || is_blank(buf[e - 2]))) {
            e--;
            while (e > s && is_blank(buf[e - 1])) e--;
        }
        if (e == s)
            continue;
        segs++;
        if (!segment_approved(a, buf + s, e - s)) {
            if (bad && bad_cap) {
                size_t n = e - s < bad_cap - 1 ? e - s : bad_cap - 1;
                memcpy(bad, buf + s, n);
                bad[n] = '\0';
            }
            return false;
        }
    }
    return segs > 0;
}
