#include "mcp_parser.h"

#include <string.h>

/* ================================================================ scanner */

typedef struct {
    const char *b;
    size_t      n;
    size_t      p;
    int         depth;
} Scan;

static const McpSpan EMPTY_SPAN = { NULL, 0 };

static void skip_ws(Scan *s)
{
    while (s->p < s->n) {
        char c = s->b[s->p];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            s->p++;
        else
            break;
    }
}

static bool is_digit(char c) { return c >= '0' && c <= '9'; }

static int hexv(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex4(const char *p, size_t avail, uint32_t *out)
{
    uint32_t v = 0;
    size_t i;
    if (avail < 4)
        return false;
    for (i = 0; i < 4; i++) {
        int h = hexv((unsigned char)p[i]);
        if (h < 0)
            return false;
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return true;
}

static bool is_cont(unsigned char c) { return (c & 0xC0u) == 0x80u; }

/* Strict UTF-8: returns the sequence length, or 0 if invalid. */
static size_t utf8_seq_len(const unsigned char *p, size_t avail)
{
    unsigned char c = p[0];
    if (c >= 0xC2 && c <= 0xDF)
        return (avail >= 2 && is_cont(p[1])) ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF) {
        if (avail < 3 || !is_cont(p[1]) || !is_cont(p[2])) return 0;
        if (c == 0xE0 && p[1] < 0xA0) return 0;   /* overlong      */
        if (c == 0xED && p[1] >= 0xA0) return 0;  /* UTF-16 surrogate */
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (avail < 4 || !is_cont(p[1]) || !is_cont(p[2]) || !is_cont(p[3])) return 0;
        if (c == 0xF0 && p[1] < 0x90) return 0;   /* overlong      */
        if (c == 0xF4 && p[1] >= 0x90) return 0;  /* > U+10FFFF    */
        return 4;
    }
    return 0;
}

/*
 * Validate and delimit a JSON string starting at s->b[s->p] == '"'.
 * `content` receives the raw text between the quotes.
 */
static McpStatus scan_string(Scan *s, McpSpan *content, bool *escaped)
{
    const char *b = s->b;
    size_t n = s->n, i = s->p + 1, start = i;
    bool esc = false;

    while (i < n) {
        unsigned char c = (unsigned char)b[i];

        if (c == '"') {
            if (content) { content->ptr = b + start; content->len = i - start; }
            if (escaped) *escaped = esc;
            s->p = i + 1;
            return MCP_OK;
        }
        if (c < 0x20)
            return MCP_ERR_SYNTAX;              /* raw control character */

        if (c == '\\') {
            esc = true;
            i++;
            if (i >= n)
                return MCP_ERR_SYNTAX;
            switch (b[i]) {
            case '"': case '\\': case '/': case 'b': case 'f':
            case 'n': case 'r': case 't':
                i++;
                break;
            case 'u': {
                uint32_t cp, lo;
                if (!hex4(b + i + 1, n - i - 1, &cp))
                    return MCP_ERR_SYNTAX;
                i += 5;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (i + 1 < n && b[i] == '\\' && b[i + 1] == 'u' &&
                        hex4(b + i + 2, n - i - 2, &lo) &&
                        lo >= 0xDC00 && lo <= 0xDFFF)
                        i += 6;
                    else
                        return MCP_ERR_UTF8;    /* lone high surrogate */
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    return MCP_ERR_UTF8;        /* lone low surrogate  */
                }
                break;
            }
            default:
                return MCP_ERR_SYNTAX;
            }
            continue;
        }

        if (c < 0x80) { i++; continue; }
        {
            size_t l = utf8_seq_len((const unsigned char *)b + i, n - i);
            if (l == 0)
                return MCP_ERR_UTF8;
            i += l;
        }
    }
    return MCP_ERR_SYNTAX;                      /* unterminated */
}

static McpStatus scan_number(Scan *s, McpSpan *raw)
{
    const char *b = s->b;
    size_t n = s->n, i = s->p;

    if (i < n && b[i] == '-')
        i++;
    if (i >= n)
        return MCP_ERR_SYNTAX;
    if (b[i] == '0') {
        i++;                                    /* no leading zeros */
    } else if (b[i] >= '1' && b[i] <= '9') {
        while (i < n && is_digit(b[i])) i++;
    } else {
        return MCP_ERR_SYNTAX;
    }
    if (i < n && b[i] == '.') {
        i++;
        if (i >= n || !is_digit(b[i]))
            return MCP_ERR_SYNTAX;
        while (i < n && is_digit(b[i])) i++;
    }
    if (i < n && (b[i] == 'e' || b[i] == 'E')) {
        i++;
        if (i < n && (b[i] == '+' || b[i] == '-'))
            i++;
        if (i >= n || !is_digit(b[i]))
            return MCP_ERR_SYNTAX;
        while (i < n && is_digit(b[i])) i++;
    }
    if (raw) { raw->ptr = b + s->p; raw->len = i - s->p; }
    s->p = i;
    return MCP_OK;
}

static McpStatus scan_lit(Scan *s, const char *lit)
{
    size_t l = strlen(lit);
    if (s->n - s->p < l || memcmp(s->b + s->p, lit, l) != 0)
        return MCP_ERR_SYNTAX;
    s->p += l;
    return MCP_OK;
}

static McpStatus walk_value(Scan *s, McpMessage *collect, const McpSpan *key);

/*
 * Walk (and thereby validate) an object. When `collect` is non-NULL every
 * string leaf below it is recorded as an McpArg, so values hidden in
 * duplicate keys, nested objects or arrays cannot escape inspection.
 */
static McpStatus walk_object(Scan *s, McpMessage *collect)
{
    McpStatus st;

    if (++s->depth > MCP_MAX_DEPTH)
        return MCP_ERR_DEPTH;
    s->p++;                                     /* '{' */
    skip_ws(s);
    if (s->p < s->n && s->b[s->p] == '}') {
        s->p++;
        s->depth--;
        return MCP_OK;
    }
    for (;;) {
        McpSpan key;
        skip_ws(s);
        if (s->p >= s->n || s->b[s->p] != '"')
            return MCP_ERR_SYNTAX;
        st = scan_string(s, &key, NULL);
        if (st != MCP_OK) return st;
        skip_ws(s);
        if (s->p >= s->n || s->b[s->p] != ':')
            return MCP_ERR_SYNTAX;
        s->p++;
        st = walk_value(s, collect, &key);
        if (st != MCP_OK) return st;
        skip_ws(s);
        if (s->p >= s->n)
            return MCP_ERR_SYNTAX;
        if (s->b[s->p] == ',') { s->p++; continue; }
        if (s->b[s->p] == '}') { s->p++; break; }
        return MCP_ERR_SYNTAX;
    }
    s->depth--;
    return MCP_OK;
}

static McpStatus walk_array(Scan *s, McpMessage *collect)
{
    McpStatus st;

    if (++s->depth > MCP_MAX_DEPTH)
        return MCP_ERR_DEPTH;
    s->p++;                                     /* '[' */
    skip_ws(s);
    if (s->p < s->n && s->b[s->p] == ']') {
        s->p++;
        s->depth--;
        return MCP_OK;
    }
    for (;;) {
        st = walk_value(s, collect, &EMPTY_SPAN);
        if (st != MCP_OK) return st;
        skip_ws(s);
        if (s->p >= s->n)
            return MCP_ERR_SYNTAX;
        if (s->b[s->p] == ',') { s->p++; continue; }
        if (s->b[s->p] == ']') { s->p++; break; }
        return MCP_ERR_SYNTAX;
    }
    s->depth--;
    return MCP_OK;
}

static McpStatus walk_value(Scan *s, McpMessage *collect, const McpSpan *key)
{
    char c;

    skip_ws(s);
    if (s->p >= s->n)
        return MCP_ERR_SYNTAX;
    c = s->b[s->p];

    switch (c) {
    case '"': {
        McpSpan v;
        bool esc = false;
        McpStatus st = scan_string(s, &v, &esc);
        if (st != MCP_OK)
            return st;
        if (collect) {
            if (collect->arg_count < MCP_MAX_ARGS) {
                McpArg *a = &collect->args[collect->arg_count++];
                a->key = *key;
                a->value = v;
                a->escaped = esc;
            } else {
                collect->args_truncated = true;
            }
        }
        return MCP_OK;
    }
    case '{': return walk_object(s, collect);
    case '[': return walk_array(s, collect);
    case 't': return scan_lit(s, "true");
    case 'f': return scan_lit(s, "false");
    case 'n': return scan_lit(s, "null");
    default:
        if (c == '-' || is_digit(c))
            return scan_number(s, NULL);
        return MCP_ERR_SYNTAX;
    }
}

/* ========================================================= unescape/utils */

static bool put_byte(char *out, size_t cap, size_t *o, unsigned v)
{
    if (*o + 1 >= cap)                          /* keep room for the NUL */
        return false;
    out[(*o)++] = (char)(unsigned char)v;
    return true;
}

static bool put_utf8(char *out, size_t cap, size_t *o, uint32_t cp)
{
    if (cp < 0x80)
        return put_byte(out, cap, o, cp);
    if (cp < 0x800)
        return put_byte(out, cap, o, 0xC0u | (cp >> 6)) &&
               put_byte(out, cap, o, 0x80u | (cp & 0x3Fu));
    if (cp < 0x10000)
        return put_byte(out, cap, o, 0xE0u | (cp >> 12)) &&
               put_byte(out, cap, o, 0x80u | ((cp >> 6) & 0x3Fu)) &&
               put_byte(out, cap, o, 0x80u | (cp & 0x3Fu));
    return put_byte(out, cap, o, 0xF0u | (cp >> 18)) &&
           put_byte(out, cap, o, 0x80u | ((cp >> 12) & 0x3Fu)) &&
           put_byte(out, cap, o, 0x80u | ((cp >> 6) & 0x3Fu)) &&
           put_byte(out, cap, o, 0x80u | (cp & 0x3Fu));
}

bool mcp_unescape(const McpSpan *raw, char *out, size_t cap, size_t *out_len)
{
    size_t i = 0, o = 0;

    if (!raw || !out || cap == 0)
        return false;
    out[0] = '\0';

    while (i < raw->len) {
        unsigned char c = (unsigned char)raw->ptr[i];
        if (c != '\\') {
            if (!put_byte(out, cap, &o, c))
                return false;
            i++;
            continue;
        }
        i++;
        if (i >= raw->len)
            return false;
        switch (raw->ptr[i]) {
        case '"':  if (!put_byte(out, cap, &o, '"'))  return false; i++; break;
        case '\\': if (!put_byte(out, cap, &o, '\\')) return false; i++; break;
        case '/':  if (!put_byte(out, cap, &o, '/'))  return false; i++; break;
        case 'b':  if (!put_byte(out, cap, &o, 8))    return false; i++; break;
        case 'f':  if (!put_byte(out, cap, &o, 12))   return false; i++; break;
        case 'n':  if (!put_byte(out, cap, &o, 10))   return false; i++; break;
        case 'r':  if (!put_byte(out, cap, &o, 13))   return false; i++; break;
        case 't':  if (!put_byte(out, cap, &o, 9))    return false; i++; break;
        case 'u': {
            uint32_t cp, lo;
            if (!hex4(raw->ptr + i + 1, raw->len - i - 1, &cp))
                return false;
            i += 5;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (i + 1 < raw->len && raw->ptr[i] == '\\' && raw->ptr[i + 1] == 'u' &&
                    hex4(raw->ptr + i + 2, raw->len - i - 2, &lo) &&
                    lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                    i += 6;
                } else {
                    return false;
                }
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                return false;
            }
            if (!put_utf8(out, cap, &o, cp))
                return false;
            break;
        }
        default:
            return false;
        }
    }
    out[o] = '\0';
    if (out_len)
        *out_len = o;
    return true;
}

bool mcp_span_equals(const McpSpan *raw, const char *literal)
{
    size_t ll;
    char tmp[260];
    size_t dl;

    if (!raw || !literal)
        return false;
    ll = strlen(literal);
    if (raw->len == 0)
        return ll == 0;
    if (!memchr(raw->ptr, '\\', raw->len))      /* fast path: no escapes */
        return raw->len == ll && memcmp(raw->ptr, literal, ll) == 0;
    if (ll > 250 || raw->len > ll * 6)          /* an escape expands <= 6x */
        return false;
    /* cap = ll + 2: a longer decoding fails to fit, hence cannot be equal */
    if (!mcp_unescape(raw, tmp, ll + 2, &dl))
        return false;
    return dl == ll && memcmp(tmp, literal, ll) == 0;
}

const char *mcp_status_str(McpStatus s)
{
    switch (s) {
    case MCP_OK:              return "ok";
    case MCP_DONE:            return "done";
    case MCP_ERR_SYNTAX:      return "syntax error";
    case MCP_ERR_UTF8:        return "invalid UTF-8 / surrogate";
    case MCP_ERR_DEPTH:       return "nesting too deep";
    case MCP_ERR_TOO_LARGE:   return "message too large";
    case MCP_ERR_NOT_OBJECT:  return "not a JSON object";
    case MCP_ERR_BATCH:       return "batch (top-level array)";
    case MCP_ERR_EMPTY_BATCH: return "empty batch";
    case MCP_ERR_TRAILING:    return "trailing bytes after message";
    case MCP_ERR_DUP_KEY:     return "duplicate key";
    case MCP_ERR_VERSION:     return "jsonrpc version not 2.0";
    case MCP_ERR_ID:          return "invalid id";
    case MCP_ERR_INVALID:     return "not a valid JSON-RPC message";
    case MCP_ERR_PARAMS:      return "malformed tools/call params";
    }
    return "unknown";
}

/* ================================================================ parsing */

enum {
    K_JSONRPC = 1u << 0,
    K_ID      = 1u << 1,
    K_METHOD  = 1u << 2,
    K_PARAMS  = 1u << 3,
    K_RESULT  = 1u << 4,
    K_ERROR   = 1u << 5
};

static unsigned classify_key(const McpSpan *k)
{
    if (mcp_span_equals(k, "jsonrpc")) return K_JSONRPC;
    if (mcp_span_equals(k, "id"))      return K_ID;
    if (mcp_span_equals(k, "method"))  return K_METHOD;
    if (mcp_span_equals(k, "params"))  return K_PARAMS;
    if (mcp_span_equals(k, "result"))  return K_RESULT;
    if (mcp_span_equals(k, "error"))   return K_ERROR;
    return 0;
}

/* Tool names that execute attacker-influenced code or queries. */
static const struct { const char *name; McpToolClass cls; } TOOL_TABLE[] = {
    { "execute_command", MCP_TOOL_SHELL },
    { "bash",            MCP_TOOL_SHELL },
    { "terminal",        MCP_TOOL_SHELL },
    { "run_command",     MCP_TOOL_SHELL },
    { "shell",           MCP_TOOL_SHELL },
    { "exec",            MCP_TOOL_SHELL },
    { "sql_query",       MCP_TOOL_SQL   },
    { "query_db",        MCP_TOOL_SQL   },
};

static McpToolClass classify_tool(const McpSpan *name)
{
    size_t i;
    for (i = 0; i < sizeof(TOOL_TABLE) / sizeof(TOOL_TABLE[0]); i++)
        if (mcp_span_equals(name, TOOL_TABLE[i].name))
            return TOOL_TABLE[i].cls;
    return MCP_TOOL_OTHER;
}

void mcp_toolset_default(McpToolSet *ts)
{
    size_t i;
    memset(ts, 0, sizeof(*ts));
    for (i = 0; i < sizeof(TOOL_TABLE) / sizeof(TOOL_TABLE[0]); i++) {
        size_t l = strlen(TOOL_TABLE[i].name);
        memcpy(ts->e[i].name, TOOL_TABLE[i].name, l + 1);
        ts->e[i].cls = TOOL_TABLE[i].cls;
        ts->n++;
    }
}

bool mcp_toolset_parse(McpToolSet *ts, const char *spec)
{
    const char *p = spec;
    McpToolSet tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (!spec || !*spec)
        return false;
    while (*p) {
        const char *end = strchr(p, ',');
        size_t l = end ? (size_t)(end - p) : strlen(p), nl = l;
        McpToolClass cls = MCP_TOOL_SHELL;
        const char *colon = memchr(p, ':', l);
        size_t i;
        if (colon) {
            size_t cl = l - (size_t)(colon - p) - 1;
            nl = (size_t)(colon - p);
            if (cl == 3 && memcmp(colon + 1, "sql", 3) == 0)            cls = MCP_TOOL_SQL;
            else if (cl == 5 && memcmp(colon + 1, "shell", 5) == 0)     cls = MCP_TOOL_SHELL;
            else return false;
        }
        if (nl == 0 || nl >= sizeof(tmp.e[0].name) || tmp.n >= MCP_TOOLSET_MAX)
            return false;
        for (i = 0; i < nl; i++) {                       /* plain names only: no escapes, no controls */
            unsigned char c = (unsigned char)p[i];
            if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\')
                return false;
        }
        memcpy(tmp.e[tmp.n].name, p, nl);
        tmp.e[tmp.n].name[nl] = '\0';
        tmp.e[tmp.n].cls = cls;
        tmp.n++;
        if (!end)
            break;
        p = end + 1;
        if (!*p)
            return false;                                /* trailing comma */
    }
    *ts = tmp;
    return true;
}

McpToolClass mcp_toolset_classify(const McpToolSet *ts, const McpSpan *name)
{
    size_t i;
    for (i = 0; i < ts->n; i++)
        if (mcp_span_equals(name, ts->e[i].name))
            return ts->e[i].cls;
    return MCP_TOOL_OTHER;
}

/* Second pass over `params` for tools/call: extract name + every argument. */
static McpStatus parse_tool_params(const char *buf, size_t len, size_t start,
                                   McpMessage *msg)
{
    Scan s;
    bool have_name = false, have_args = false;
    McpStatus st;

    s.b = buf; s.n = len; s.p = start; s.depth = 1;
    skip_ws(&s);
    if (s.p >= s.n || s.b[s.p] != '{')
        return MCP_ERR_PARAMS;
    s.depth = 2;
    s.p++;
    skip_ws(&s);
    if (s.p < s.n && s.b[s.p] == '}')
        return MCP_ERR_PARAMS;                  /* no tool name */

    for (;;) {
        McpSpan key;
        skip_ws(&s);
        if (s.p >= s.n || s.b[s.p] != '"')
            return MCP_ERR_SYNTAX;
        st = scan_string(&s, &key, NULL);
        if (st != MCP_OK) return st;
        skip_ws(&s);
        if (s.p >= s.n || s.b[s.p] != ':')
            return MCP_ERR_SYNTAX;
        s.p++;
        skip_ws(&s);
        if (s.p >= s.n)
            return MCP_ERR_SYNTAX;

        if (mcp_span_equals(&key, "name")) {
            if (have_name) return MCP_ERR_DUP_KEY;
            if (s.b[s.p] != '"') return MCP_ERR_PARAMS;
            st = scan_string(&s, &msg->tool_name, NULL);
            if (st != MCP_OK) return st;
            have_name = true;
        } else if (mcp_span_equals(&key, "arguments")) {
            if (have_args) return MCP_ERR_DUP_KEY;
            st = walk_value(&s, msg, &EMPTY_SPAN);
            if (st != MCP_OK) return st;
            have_args = true;
        } else {
            st = walk_value(&s, NULL, &EMPTY_SPAN);
            if (st != MCP_OK) return st;
        }

        skip_ws(&s);
        if (s.p >= s.n)
            return MCP_ERR_SYNTAX;
        if (s.b[s.p] == ',') { s.p++; continue; }
        if (s.b[s.p] == '}') break;
        return MCP_ERR_SYNTAX;
    }

    if (!have_name)
        return MCP_ERR_PARAMS;
    msg->tool_class = classify_tool(&msg->tool_name);
    return MCP_OK;
}

McpStatus mcp_parse(const char *buf, size_t len, McpMessage *msg)
{
    Scan s;
    unsigned seen = 0;
    bool version_ok = false;
    size_t params_start = 0;
    McpStatus st;

    if (!msg)
        return MCP_ERR_SYNTAX;
    memset(msg, 0, sizeof(*msg));
    if (!buf)
        return MCP_ERR_SYNTAX;
    if (len > MCP_MAX_MESSAGE)
        return MCP_ERR_TOO_LARGE;

    s.b = buf; s.n = len; s.p = 0; s.depth = 1;
    skip_ws(&s);
    if (s.p >= s.n)
        return MCP_ERR_SYNTAX;
    if (buf[s.p] == '[')
        return MCP_ERR_BATCH;
    if (buf[s.p] != '{')
        return MCP_ERR_NOT_OBJECT;

    s.p++;
    skip_ws(&s);
    if (s.p < s.n && buf[s.p] == '}') {
        s.p++;                                  /* "{}": rejected below */
    } else {
        for (;;) {
            McpSpan key;
            unsigned which;

            skip_ws(&s);
            if (s.p >= s.n || buf[s.p] != '"')
                return MCP_ERR_SYNTAX;
            st = scan_string(&s, &key, NULL);
            if (st != MCP_OK) return st;
            skip_ws(&s);
            if (s.p >= s.n || buf[s.p] != ':')
                return MCP_ERR_SYNTAX;
            s.p++;
            skip_ws(&s);
            if (s.p >= s.n)
                return MCP_ERR_SYNTAX;

            which = classify_key(&key);
            if (which) {
                if (seen & which)
                    return MCP_ERR_DUP_KEY;
                seen |= which;
            }

            switch (which) {
            case K_JSONRPC: {
                McpSpan v;
                if (buf[s.p] != '"')
                    return MCP_ERR_VERSION;
                st = scan_string(&s, &v, NULL);
                if (st != MCP_OK) return st;
                if (!mcp_span_equals(&v, "2.0"))
                    return MCP_ERR_VERSION;
                version_ok = true;
                break;
            }
            case K_ID: {
                size_t st0 = s.p;
                char c = buf[s.p];
                McpSpan raw;
                if (c == '"') {
                    st = scan_string(&s, NULL, NULL);
                    if (st != MCP_OK) return st;
                    msg->id.kind = MCP_ID_STRING;
                } else if (c == '-' || is_digit(c)) {
                    st = scan_number(&s, NULL);
                    if (st != MCP_OK) return st;
                    msg->id.kind = MCP_ID_NUMBER;
                } else if (c == 'n') {
                    st = scan_lit(&s, "null");
                    if (st != MCP_OK) return st;
                    msg->id.kind = MCP_ID_NULL;
                } else {
                    return MCP_ERR_ID;
                }
                raw.ptr = buf + st0;
                raw.len = s.p - st0;
                msg->id.raw = raw;
                break;
            }
            case K_METHOD: {
                if (buf[s.p] != '"')
                    return MCP_ERR_INVALID;
                st = scan_string(&s, &msg->method, NULL);
                if (st != MCP_OK) return st;
                break;
            }
            case K_PARAMS:
                params_start = s.p;
                st = walk_value(&s, NULL, &EMPTY_SPAN);
                if (st != MCP_OK) return st;
                break;
            default: /* result, error, or an unrelated member */
                st = walk_value(&s, NULL, &EMPTY_SPAN);
                if (st != MCP_OK) return st;
                break;
            }

            skip_ws(&s);
            if (s.p >= s.n)
                return MCP_ERR_SYNTAX;
            if (buf[s.p] == ',') { s.p++; continue; }
            if (buf[s.p] == '}') { s.p++; break; }
            return MCP_ERR_SYNTAX;
        }
    }

    skip_ws(&s);
    if (s.p != s.n)
        return MCP_ERR_TRAILING;

    if (!version_ok)
        return MCP_ERR_VERSION;

    if (seen & K_METHOD) {
        if (seen & (K_RESULT | K_ERROR))
            return MCP_ERR_INVALID;
        msg->kind = (seen & K_ID) ? MCP_KIND_REQUEST : MCP_KIND_NOTIFICATION;
    } else if ((seen & K_ID) && (((seen & K_RESULT) != 0) != ((seen & K_ERROR) != 0))) {
        msg->kind = MCP_KIND_RESPONSE;
    } else {
        return MCP_ERR_INVALID;
    }

    if ((seen & K_METHOD) && mcp_span_equals(&msg->method, "tools/call")) {
        msg->is_tools_call = true;
        if (!(seen & K_PARAMS))
            return MCP_ERR_PARAMS;
        st = parse_tool_params(buf, len, params_start, msg);
        if (st != MCP_OK)
            return st;
    }
    return MCP_OK;
}

McpStatus mcp_batch_next(const char *buf, size_t len, size_t *cursor, McpSpan *item)
{
    Scan s;
    size_t start;
    McpStatus st;

    if (!buf || !cursor || !item)
        return MCP_ERR_SYNTAX;
    if (len > MCP_MAX_MESSAGE)
        return MCP_ERR_TOO_LARGE;

    s.b = buf; s.n = len; s.p = 0; s.depth = 1;

    if (*cursor == 0) {
        skip_ws(&s);
        if (s.p >= s.n || buf[s.p] != '[')
            return MCP_ERR_SYNTAX;
        s.p++;
        skip_ws(&s);
        if (s.p < s.n && buf[s.p] == ']')
            return MCP_ERR_EMPTY_BATCH;
    } else {
        s.p = *cursor;
        skip_ws(&s);
        if (s.p >= s.n)
            return MCP_ERR_SYNTAX;
        if (buf[s.p] == ']') {
            s.p++;
            skip_ws(&s);
            return (s.p == s.n) ? MCP_DONE : MCP_ERR_TRAILING;
        }
        if (buf[s.p] != ',')
            return MCP_ERR_SYNTAX;
        s.p++;
        skip_ws(&s);
    }

    if (s.p >= s.n)
        return MCP_ERR_SYNTAX;
    if (buf[s.p] != '{')
        return MCP_ERR_NOT_OBJECT;

    start = s.p;
    st = walk_value(&s, NULL, &EMPTY_SPAN);
    if (st != MCP_OK)
        return st;
    item->ptr = buf + start;
    item->len = s.p - start;
    *cursor = s.p;
    return MCP_OK;
}

bool mcp_should_inspect(const McpMessage *msg)
{
    return msg && msg->is_tools_call && msg->tool_class != MCP_TOOL_OTHER;
}

bool mcp_command_text(const McpMessage *msg, char *out, size_t cap, size_t *out_len)
{
    size_t o = 0, i;

    if (!msg || !out || cap == 0 || msg->args_truncated)
        return false;                           /* truncated => not fully visible */
    out[0] = '\0';

    for (i = 0; i < msg->arg_count; i++) {
        size_t l = 0;
        if (i > 0) {
            if (o + 1 >= cap)
                return false;
            out[o++] = ' ';
        }
        if (!mcp_unescape(&msg->args[i].value, out + o, cap - o, &l))
            return false;
        o += l;
    }
    out[o] = '\0';
    if (out_len)
        *out_len = o;
    return true;
}

/* ============================================================ error reply */

typedef struct {
    char  *o;
    size_t cap;
    size_t n;
    bool   ok;
} Out;

static void out_put(Out *w, const char *s, size_t l)
{
    if (!w->ok)
        return;
    if (w->n + l + 1 > w->cap) { w->ok = false; return; }
    memcpy(w->o + w->n, s, l);
    w->n += l;
}

static void out_lit(Out *w, const char *s) { out_put(w, s, strlen(s)); }

static void out_int(Out *w, int v)
{
    char t[16];
    size_t k = sizeof(t);
    unsigned u = (v < 0) ? (0u - (unsigned)v) : (unsigned)v;

    do {
        t[--k] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u != 0 && k > 1);
    if (v < 0)
        t[--k] = '-';
    out_put(w, t + k, sizeof(t) - k);
}

static void out_json_escaped(Out *w, const char *s)
{
    static const char HEX[] = "0123456789abcdef";
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"')       out_lit(w, "\\\"");
        else if (c == '\\') out_lit(w, "\\\\");
        else if (c == '\n') out_lit(w, "\\n");
        else if (c == '\r') out_lit(w, "\\r");
        else if (c == '\t') out_lit(w, "\\t");
        else if (c < 0x20) {
            char u[6] = { '\\', 'u', '0', '0', HEX[c >> 4], HEX[c & 0xF] };
            out_put(w, u, sizeof(u));
        } else {
            out_put(w, (const char *)&c, 1);
        }
    }
}

size_t mcp_format_error(char *out, size_t cap, const McpId *id, int code,
                        const char *message)
{
    Out w;

    if (!out || cap == 0)
        return 0;
    w.o = out; w.cap = cap; w.n = 0; w.ok = true;

    out_lit(&w, "{\"jsonrpc\":\"2.0\",\"id\":");
    if (id && id->kind != MCP_ID_NONE && id->raw.ptr && id->raw.len > 0)
        out_put(&w, id->raw.ptr, id->raw.len);
    else
        out_lit(&w, "null");
    out_lit(&w, ",\"error\":{\"code\":");
    out_int(&w, code);
    out_lit(&w, ",\"message\":\"");
    out_json_escaped(&w, message ? message : "");
    out_lit(&w, "\"}}");

    if (!w.ok) {
        out[0] = '\0';
        return 0;
    }
    out[w.n] = '\0';
    return w.n;
}

/* ================================================================ framing */

void mcp_framer_reset(McpFramer *f)
{
    if (!f)
        return;
    f->len = 0;
    f->arr_stack = 0;
    f->depth = 0;
    f->in_string = false;
    f->escape = false;
    f->started = false;
}

void mcp_framer_init(McpFramer *f, char *storage, size_t cap)
{
    if (!f)
        return;
    f->buf = storage;
    f->cap = cap;
    mcp_framer_reset(f);
}

McpFrameStatus mcp_framer_feed(McpFramer *f, const char *data, size_t n,
                               size_t *consumed)
{
    size_t i;
    size_t used = 0;

    if (consumed)
        *consumed = 0;
    if (!f || !f->buf || f->cap < 2 || (!data && n > 0))
        return MCP_FRAME_GARBAGE;

    /* A completed message stays READY until the caller resets the framer. */
    if (f->started && f->depth == 0 && f->len > 0)
        return MCP_FRAME_READY;

    for (i = 0; i < n; i++) {
        char c = data[i];

        if (!f->started) {
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                used++;
                continue;                       /* whitespace between messages */
            }
            if (c != '{' && c != '[') {
                if (consumed) *consumed = used;
                return MCP_FRAME_GARBAGE;
            }
            f->started = true;
            f->depth = 0;
        }

        if (f->len + 1 >= f->cap) {             /* reserve 1 byte for NUL */
            if (consumed) *consumed = used;
            return MCP_FRAME_OVERFLOW;
        }
        f->buf[f->len++] = c;
        used++;

        if (f->in_string) {
            if (f->escape)          f->escape = false;
            else if (c == '\\')     f->escape = true;
            else if (c == '"')      f->in_string = false;
            continue;
        }

        if (c == '"') {
            f->in_string = true;
        } else if (c == '{' || c == '[') {
            if (f->depth >= MCP_MAX_DEPTH) {
                if (consumed) *consumed = used;
                return MCP_FRAME_GARBAGE;
            }
            if (c == '[')
                f->arr_stack |= (1u << f->depth);
            else
                f->arr_stack &= ~(1u << f->depth);
            f->depth++;
        } else if (c == '}' || c == ']') {
            bool was_array;
            if (f->depth == 0) {
                if (consumed) *consumed = used;
                return MCP_FRAME_GARBAGE;
            }
            f->depth--;
            was_array = ((f->arr_stack >> f->depth) & 1u) != 0;
            if (was_array != (c == ']')) {
                if (consumed) *consumed = used;
                return MCP_FRAME_GARBAGE;       /* mismatched bracket */
            }
            if (f->depth == 0) {
                f->buf[f->len] = '\0';
                if (consumed) *consumed = used;
                return MCP_FRAME_READY;
            }
        }
    }

    if (consumed)
        *consumed = used;
    return MCP_FRAME_NEED_MORE;
}
