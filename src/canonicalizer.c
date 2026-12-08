#include "canonicalizer.h"

#include <string.h>

/* ------------------------------------------------------------ char helpers */

static bool is_blank(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r';
}

static bool is_ident_start(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static bool is_ident_char(unsigned char c)
{
    return is_ident_start(c) || (c >= '0' && c <= '9');
}

static int hexval(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Characters that end a shell word / separate commands in canonical text. */
static bool is_word_delim(unsigned char c)
{
    return c == ' ' || c == ';' || c == '|' || c == '&' || c == '(' ||
           c == ')' || c == '<' || c == '>' || c == '`';
}

/* Characters after which a new command starts. */
static bool is_segment_start(unsigned char c)
{
    return c == ';' || c == '|' || c == '&' || c == '(' || c == '`';
}

/*
 * Append one byte to the output. Blanks are squeezed into a single space
 * (and dropped at the start of the output); newlines become ';' because an
 * unquoted newline separates commands.
 */
static void emit(char *buf, size_t *w, unsigned char c)
{
    if (is_blank(c)) {
        if (*w > 0 && buf[*w - 1] != ' ')
            buf[(*w)++] = ' ';
        return;
    }
    if (c == '\n')
        c = ';';
    buf[(*w)++] = (char)c;
}

/* ------------------------------------------------------ pass 1: tokenizer */

/*
 * Handle a '$' at buf[r]. Returns the number of input bytes consumed
 * (output has already been emitted), or 0 if the '$' is ordinary.
 *
 * Invariant used throughout: the write index never overtakes the read index,
 * because every construct emits at most as many bytes as it consumes.
 */
static size_t handle_dollar(char *buf, size_t len, size_t r, size_t *w,
                            unsigned *fl, bool unquoted)
{
    const char *p = buf + r;
    size_t rem = len - r;

    /* $'...'  ANSI-C quoting */
    if (unquoted && rem >= 2 && p[1] == '\'') {
        size_t k = 2;
        *fl |= CANON_FLAG_ANSI_C;
        while (k < rem) {
            unsigned char c = (unsigned char)p[k];
            if (c == '\'')
                return k + 1;
            if (c != '\\') {
                if (c == '\0') *fl |= CANON_FLAG_NUL;
                else emit(buf, w, c);
                k++;
                continue;
            }
            k++;
            if (k >= rem)
                break;
            c = (unsigned char)p[k];
            switch (c) {
            case 'n': emit(buf, w, '\n'); k++; break;
            case 't': emit(buf, w, '\t'); k++; break;
            case 'r': emit(buf, w, '\r'); k++; break;
            case 'v': emit(buf, w, '\v'); k++; break;
            case 'f': emit(buf, w, '\f'); k++; break;
            case 'a': emit(buf, w, 7);    k++; break;
            case 'b': emit(buf, w, 8);    k++; break;
            case 'e': case 'E': emit(buf, w, 27); k++; break;
            case '\\': case '\'': case '"': case '?':
                emit(buf, w, c); k++; break;
            case 'x': {
                int v = 0, d = 0;
                k++;
                while (d < 2 && k < rem && hexval((unsigned char)p[k]) >= 0) {
                    v = v * 16 + hexval((unsigned char)p[k]);
                    k++; d++;
                }
                if (d == 0) { emit(buf, w, '\\'); emit(buf, w, 'x'); }
                else if (v == 0) *fl |= CANON_FLAG_NUL;
                else emit(buf, w, (unsigned char)v);
                break;
            }
            case '0': case '1': case '2': case '3':
            case '4': case '5': case '6': case '7': {
                int v = 0, d = 0;
                while (d < 3 && k < rem && p[k] >= '0' && p[k] <= '7') {
                    v = v * 8 + (p[k] - '0');
                    k++; d++;
                }
                v &= 0xFF;
                if (v == 0) *fl |= CANON_FLAG_NUL;
                else emit(buf, w, (unsigned char)v);
                break;
            }
            case 'u': case 'U': {
                int max = (c == 'u') ? 4 : 8, d = 0;
                unsigned long v = 0;
                k++;
                while (d < max && k < rem && hexval((unsigned char)p[k]) >= 0) {
                    v = v * 16 + (unsigned long)hexval((unsigned char)p[k]);
                    k++; d++;
                }
                if (v == 0) *fl |= CANON_FLAG_NUL;
                else if (v < 0x80) emit(buf, w, (unsigned char)v);
                else emit(buf, w, '?'); /* non-ASCII: cannot matter to ASCII rules */
                break;
            }
            default:
                emit(buf, w, '\\');
                emit(buf, w, c);
                k++;
                break;
            }
        }
        return k; /* unterminated: consumed everything */
    }

    /* $"..." locale quoting: drop the '$', let the quote be handled normally */
    if (unquoted && rem >= 2 && p[1] == '"') {
        *fl |= CANON_FLAG_QUOTES;
        return 1;
    }

    /* $() is an empty command substitution: it vanishes, so it can split a word */
    if (rem >= 3 && p[1] == '(' && p[2] == ')') {
        *fl |= CANON_FLAG_EMPTY;
        return 3;
    }

    /* $@ $* $1..$9 expand to nothing in a non-interactive command */
    if (rem >= 2 && (p[1] == '@' || p[1] == '*' || (p[1] >= '1' && p[1] <= '9'))) {
        *fl |= CANON_FLAG_EMPTY;
        return 2;
    }
    if (rem >= 4 && p[1] == '{' && p[3] == '}' &&
        (p[2] == '@' || p[2] == '*' || (p[2] >= '1' && p[2] <= '9'))) {
        *fl |= CANON_FLAG_EMPTY;
        return 4;
    }

    /* ${IFS}  ${IFS%?}  ${IFS:0:1} ... */
    if (rem >= 6 && memcmp(p, "${IFS", 5) == 0 &&
        (p[5] == '}' || p[5] == '%' || p[5] == ':' || p[5] == '#' || p[5] == '/')) {
        size_t k = 5;
        while (k < rem && k < 32 && p[k] != '}')
            k++;
        if (k < rem && p[k] == '}') {
            emit(buf, w, ' ');
            *fl |= CANON_FLAG_IFS;
            return k + 1;
        }
        return 0;
    }

    /* $IFS (not a prefix of a longer identifier) */
    if (rem >= 4 && memcmp(p, "$IFS", 4) == 0 &&
        (rem == 4 || !is_ident_char((unsigned char)p[4]))) {
        emit(buf, w, ' ');
        *fl |= CANON_FLAG_IFS;
        return 4;
    }

    return 0;
}

enum { Q_NONE, Q_SINGLE, Q_DOUBLE };

static size_t tokenize(char *buf, size_t len, unsigned *fl)
{
    size_t r = 0, w = 0;
    int q = Q_NONE;

    while (r < len) {
        unsigned char c = (unsigned char)buf[r];

        if (c == '\0') { *fl |= CANON_FLAG_NUL; r++; continue; }

        if (q == Q_SINGLE) {
            if (c == '\'') { q = Q_NONE; r++; continue; }
            emit(buf, &w, c);
            r++;
            continue;
        }

        if (q == Q_DOUBLE) {
            if (c == '"') { q = Q_NONE; r++; continue; }
            if (c == '\\' && r + 1 < len) {
                unsigned char n = (unsigned char)buf[r + 1];
                if (n == '\n') { r += 2; continue; }
                if (n == '"' || n == '\\' || n == '$' || n == '`') {
                    emit(buf, &w, n);
                    *fl |= CANON_FLAG_ESCAPES;
                    r += 2;
                    continue;
                }
                emit(buf, &w, '\\');
                r++;
                continue;
            }
            if (c == '`' && r + 1 < len && buf[r + 1] == '`') {   /* empty backticks */
                *fl |= CANON_FLAG_EMPTY;
                r += 2;
                continue;
            }
            if (c == '$') {
                size_t used = handle_dollar(buf, len, r, &w, fl, false);
                if (used) { r += used; continue; }
            }
            emit(buf, &w, c);
            r++;
            continue;
        }

        /* unquoted */
        if (c == '\'') { q = Q_SINGLE; *fl |= CANON_FLAG_QUOTES; r++; continue; }
        if (c == '"')  { q = Q_DOUBLE; *fl |= CANON_FLAG_QUOTES; r++; continue; }
        if (c == '\\') {
            if (r + 1 >= len) { r++; continue; }
            unsigned char n = (unsigned char)buf[r + 1];
            if (n == '\n') { r += 2; continue; }
            if (n == '\0') { *fl |= CANON_FLAG_NUL; r += 2; continue; }
            emit(buf, &w, n);
            *fl |= CANON_FLAG_ESCAPES;
            r += 2;
            continue;
        }
        if (c == '`' && r + 1 < len && buf[r + 1] == '`') {       /* empty backticks */
            *fl |= CANON_FLAG_EMPTY;
            r += 2;
            continue;
        }
        if (c == '$') {
            size_t used = handle_dollar(buf, len, r, &w, fl, true);
            if (used) { r += used; continue; }
        }
        emit(buf, &w, c);
        r++;
    }

    while (w > 0 && buf[w - 1] == ' ')
        w--;
    buf[w] = '\0';
    return w;
}

/* -------------------------------------------------- pass 2: wrapper strip */

static size_t skip_spaces(const char *p, size_t n, size_t pos)
{
    while (pos < n && p[pos] == ' ')
        pos++;
    return pos;
}

static size_t word_end(const char *p, size_t n, size_t pos)
{
    while (pos < n && !is_word_delim((unsigned char)p[pos]))
        pos++;
    return pos;
}

static const char *base_name(const char *w, size_t n, size_t *out_len)
{
    size_t i = n;
    while (i > 0 && w[i - 1] != '/')
        i--;
    *out_len = n - i;
    return w + i;
}

static bool lit_eq(const char *w, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    return n == l && memcmp(w, lit, l) == 0;
}

static bool in_list(const char *w, size_t n, const char *const *list)
{
    for (; *list; list++)
        if (lit_eq(w, n, *list))
            return true;
    return false;
}

static const char *const SHELLS[] = {
    "bash", "sh", "zsh", "dash", "ksh", "ash", "csh", "tcsh", "fish", NULL
};
static const char *const PREFIX_CMDS[] = {
    "sudo", "doas", "env", "exec", "nohup", "command", "time", "nice",
    "setsid", "stdbuf", NULL
};
static const char *const OPT_WITH_ARG[] = {
    "-u", "-g", "-h", "-p", "-r", "-t", "-C", "-T", "-D", "-U", NULL
};

static bool is_assignment(const char *w, size_t n)
{
    size_t i = 0;
    if (n == 0 || !is_ident_start((unsigned char)w[0]))
        return false;
    while (i < n && is_ident_char((unsigned char)w[i]))
        i++;
    return i < n && w[i] == '=';
}

/*
 * Look for "[prefix-cmds] <shell> [opts] -c " or "[prefix-cmds] eval " at the
 * start of p. On success *off is where the wrapper word begins (prefix
 * commands are kept) and *cut is how many bytes to delete from there.
 */
static bool find_wrapper(const char *p, size_t n, size_t *off, size_t *cut)
{
    size_t pos = 0;

    /* skip sudo/env/exec/... together with their options and assignments */
    for (;;) {
        size_t we = word_end(p, n, pos);
        size_t bl;
        const char *bn;
        if (we == pos)
            return false;
        bn = base_name(p + pos, we - pos, &bl);
        if (!in_list(bn, bl, PREFIX_CMDS))
            break;
        pos = we;
        for (;;) {
            size_t s, e;
            pos = skip_spaces(p, n, pos);
            s = pos;
            e = word_end(p, n, s);
            if (e == s)
                break;
            if (p[s] == '-') {
                pos = e;
                if (in_list(p + s, e - s, OPT_WITH_ARG)) {
                    pos = skip_spaces(p, n, pos);
                    pos = word_end(p, n, pos);
                }
                continue;
            }
            if (is_assignment(p + s, e - s)) { pos = e; continue; }
            break;
        }
        pos = skip_spaces(p, n, pos);
    }

    {
        size_t ws = pos, we = word_end(p, n, ws), bl;
        const char *bn = base_name(p + ws, we - ws, &bl);

        if (lit_eq(bn, bl, "eval")) {
            *off = ws;
            *cut = skip_spaces(p, n, we) - ws;
            return true;
        }

        if (in_list(bn, bl, SHELLS)) {
            size_t q = we;
            for (;;) {
                size_t s, e, k;
                bool found = false;
                q = skip_spaces(p, n, q);
                s = q;
                e = word_end(p, n, s);
                if (e == s)
                    return false;
                if (p[s] != '-' && p[s] != '+')
                    return false;                 /* script path / bare command */
                if (e - s == 2 && p[s] == '-' && p[s + 1] == '-')
                    return false;
                if (e - s == 2 && p[s + 1] == 'o') { /* -o NAME / +o NAME */
                    q = skip_spaces(p, n, e);
                    q = word_end(p, n, q);
                    continue;
                }
                if (p[s] == '-' && e - s >= 2 && p[s + 1] != '-') {
                    for (k = s + 1; k < e; k++)
                        if (p[k] == 'c')
                            found = true;
                }
                q = e;
                if (found) {
                    q = skip_spaces(p, n, q);
                    *off = ws;
                    *cut = q - ws;
                    return true;
                }
            }
        }
    }
    return false;
}

static size_t strip_wrappers(char *buf, size_t len, bool *stripped)
{
    size_t i = 0;
    bool at_start = true;

    while (i < len) {
        unsigned char c = (unsigned char)buf[i];

        if (c == ' ') { i++; continue; }
        if (is_segment_start(c)) { at_start = true; i++; continue; }

        if (at_start) {
            size_t off, cut;
            if (find_wrapper(buf + i, len - i, &off, &cut) && cut > 0) {
                size_t from = i + off;
                memmove(buf + from, buf + from + cut, len - from - cut);
                len -= cut;
                buf[len] = '\0';
                *stripped = true;
                continue;                 /* re-inspect: wrappers can nest */
            }
            at_start = false;
        }
        i++;
    }
    while (len > 0 && buf[len - 1] == ' ')
        len--;
    buf[len] = '\0';
    return len;
}

/* ------------------------------------------------- pass 3: path collapsing */

static bool last_seg_is_dotdot(const char *d, size_t base, size_t w)
{
    return w - base >= 2 && d[w - 1] == '.' && d[w - 2] == '.' &&
           (w - 2 == base || d[w - 3] == '/');
}

/*
 * Collapse ".", "..", and repeated '/' in src[0..n) into dst (dst <= src, the
 * regions may overlap). Returns the new length. Leading "./" and trailing '/'
 * are preserved; ".." above the root of an absolute path is discarded and
 * leading ".." of a relative path is kept.
 */
static size_t collapse_path(char *dst, const char *src, size_t n, bool *dotdot)
{
    bool absolute = n > 0 && src[0] == '/';
    bool trailing = n > 1 && src[n - 1] == '/';
    size_t w = 0, r = 0, base;

    if (absolute) {
        dst[w++] = '/';
        r = 1;
    } else if (n >= 2 && src[0] == '.' && src[1] == '/') {
        dst[w++] = '.';
        dst[w++] = '/';
        r = 2;
    }
    base = w;

    while (r < n) {
        size_t s, sl;
        while (r < n && src[r] == '/')
            r++;
        if (r >= n)
            break;
        s = r;
        while (r < n && src[r] != '/')
            r++;
        sl = r - s;

        if (sl == 1 && src[s] == '.')
            continue;

        if (sl == 2 && src[s] == '.' && src[s + 1] == '.') {
            *dotdot = true;
            if (w > base && !last_seg_is_dotdot(dst, base, w)) {
                size_t k = w;
                while (k > base && dst[k - 1] != '/')
                    k--;
                w = (k > base) ? k - 1 : base;
            } else if (!absolute) {
                if (w > 0 && dst[w - 1] != '/')
                    dst[w++] = '/';
                dst[w++] = '.';
                dst[w++] = '.';
            }
            continue;
        }

        if (w > 0 && dst[w - 1] != '/')
            dst[w++] = '/';
        memmove(dst + w, src + s, sl);
        w += sl;
    }

    if (w == 0 && !absolute)
        dst[w++] = '.';
    if (trailing && w > 0 && dst[w - 1] != '/')
        dst[w++] = '/';
    return w;
}

static bool has_url_scheme(const char *t, size_t n)
{
    size_t i;
    for (i = 0; i + 2 < n; i++)
        if (t[i] == ':' && t[i + 1] == '/' && t[i + 2] == '/')
            return true;
    return false;
}

static size_t collapse_paths(char *buf, size_t len, unsigned *fl)
{
    size_t r = 0, w = 0;

    while (r < len) {
        size_t e, tlen, first_slash, ps, i, cl;
        bool dotdot = false;

        if (is_word_delim((unsigned char)buf[r])) {
            buf[w++] = buf[r++];
            continue;
        }
        e = r;
        while (e < len && !is_word_delim((unsigned char)buf[e]))
            e++;
        tlen = e - r;

        first_slash = tlen;
        for (i = 0; i < tlen; i++)
            if (buf[r + i] == '/') { first_slash = i; break; }

        if (first_slash == tlen || has_url_scheme(buf + r, tlen)) {
            memmove(buf + w, buf + r, tlen);
            w += tlen;
            r = e;
            continue;
        }

        /* --opt=/path : collapse only the part after the last '=' */
        ps = 0;
        for (i = 0; i < first_slash; i++)
            if (buf[r + i] == '=')
                ps = i + 1;

        memmove(buf + w, buf + r, ps);
        cl = collapse_path(buf + w + ps, buf + r + ps, tlen - ps, &dotdot);
        if (dotdot)
            *fl |= CANON_FLAG_PATH;
        w += ps + cl;
        r = e;
    }
    buf[w] = '\0';
    return w;
}

/* ----------------------------------------------------- post-scan & driver */

static void scan_dynamic(const char *buf, size_t len, unsigned *fl)
{
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '`') {
            *fl |= CANON_FLAG_DYNAMIC;
        } else if (c == '$' && i + 1 < len) {
            unsigned char n = (unsigned char)buf[i + 1];
            if (is_ident_start(n) || n == '{' || n == '(')
                *fl |= CANON_FLAG_DYNAMIC;
        } else if (c == '{' && (i == 0 || buf[i - 1] != '$')) {
            size_t k = i + 1;
            bool comma = false;
            while (k < len && buf[k] != '}') {
                if (buf[k] == ',') comma = true;
                k++;
            }
            if (k < len && comma)
                *fl |= CANON_FLAG_BRACE;
        }
    }
}

size_t canon_normalize(char *buf, size_t len, unsigned opts, unsigned *flags_out)
{
    unsigned fl = 0;
    int depth = 0;

    if (!buf) {
        if (flags_out) *flags_out = 0;
        return 0;
    }

    for (;;) {
        bool stripped = false;
        len = tokenize(buf, len, &fl);
        len = strip_wrappers(buf, len, &stripped);
        if (!stripped) {
            /* After unwrapping, text that was single-quoted inside the wrapper's argument has
             * lost its quotes but was left literal by the previous pass (eval 'eval "r${9}m"'):
             * settle it. Only needed when a wrapper was stripped; bounded by the depth cap. */
            size_t before = len;
            if (depth == 0)
                break;
            len = tokenize(buf, len, &fl);              /* in place: len must follow it */
            if (len == before || ++depth >= CANON_MAX_DEPTH)
                break;
            continue;
        }
        fl |= CANON_FLAG_WRAPPER;
        if (++depth >= CANON_MAX_DEPTH) {
            bool more = false;
            len = tokenize(buf, len, &fl);
            len = strip_wrappers(buf, len, &more);
            if (more)
                fl |= CANON_FLAG_DEEP;
            len = tokenize(buf, len, &fl);
            break;
        }
    }

    len = collapse_paths(buf, len, &fl);
    scan_dynamic(buf, len, &fl);

    if (opts & CANON_OPT_LOWERCASE) {
        size_t i;
        for (i = 0; i < len; i++)
            if (buf[i] >= 'A' && buf[i] <= 'Z')
                buf[i] = (char)(buf[i] + ('a' - 'A'));
    }

    buf[len] = '\0';
    if (flags_out)
        *flags_out = fl;
    return len;
}

int canon_threat_weight(unsigned flags)
{
    int s = 0;
    if (flags & CANON_FLAG_IFS)    s += 3;
    if (flags & CANON_FLAG_ANSI_C) s += 3;
    if (flags & CANON_FLAG_EMPTY)  s += 3;
    if (flags & CANON_FLAG_NUL)    s += 5;
    if (flags & CANON_FLAG_DEEP)   s += 3;
    if (flags & CANON_FLAG_PATH)   s += 1;
    return s;
}
