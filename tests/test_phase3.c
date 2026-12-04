#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "aho_corasick.h"
#include "canonicalizer.h"
#include "common.h"
#include "entropy.h"
#include "mcp_parser.h"
#include "ring_buffer.h" /* MAX_PAYLOAD_LEN */

#include <stdio.h>
#include <string.h>

static int checks = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

#define CHECK_ST(str, want)                                                  \
    do {                                                                     \
        McpMessage m_;                                                       \
        McpStatus got_ = mcp_parse((str), strlen(str), &m_);                 \
        checks++;                                                            \
        if (got_ != (want)) {                                                \
            fprintf(stderr, "FAIL %s:%d: [%s]\n  got=%s want=%s\n",          \
                    __FILE__, __LINE__, (str), mcp_status_str(got_),         \
                    mcp_status_str(want));                                   \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static bool span_is(McpSpan sp, const char *lit)
{
    return sp.len == strlen(lit) && (sp.len == 0 || memcmp(sp.ptr, lit, sp.len) == 0);
}

#define HDR     "{\"jsonrpc\":\"2.0\",\"id\":1,"
#define TC_HEAD HDR "\"method\":\"tools/call\",\"params\":"
#define TC(tool, args) TC_HEAD "{\"name\":\"" tool "\",\"arguments\":" args "}}"

/* ---------------------------------------------------------------- basics */

static void test_basic(void)
{
    McpMessage m;
    char text[256];
    size_t tl;

    CHECK(mcp_parse(TC("bash", "{\"command\":\"rm -rf /\"}"),
                    strlen(TC("bash", "{\"command\":\"rm -rf /\"}")), &m) == MCP_OK);
    CHECK(m.kind == MCP_KIND_REQUEST);
    CHECK(m.id.kind == MCP_ID_NUMBER && span_is(m.id.raw, "1"));
    CHECK(m.is_tools_call && m.tool_class == MCP_TOOL_SHELL);
    CHECK(span_is(m.tool_name, "bash"));
    CHECK(m.arg_count == 1 && span_is(m.args[0].key, "command") &&
          span_is(m.args[0].value, "rm -rf /") && !m.args[0].escaped);
    CHECK(mcp_should_inspect(&m));
    CHECK(mcp_command_text(&m, text, sizeof(text), &tl) && tl == 8 && strcmp(text, "rm -rf /") == 0);

    /* the spec's own example id */
    {
        const char *s = "{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/call\","
                        "\"params\":{\"name\":\"execute_command\",\"arguments\":{\"command\":\"ls\"}}}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(span_is(m.id.raw, "101") && m.tool_class == MCP_TOOL_SHELL);
    }

    /* key order must not matter; extra members are tolerated and skipped */
    {
        const char *s = "{\"params\":{\"_meta\":{\"k\":[1,2,{\"z\":null}]},\"arguments\":{\"command\":\"id\"},"
                        "\"name\":\"terminal\"},\"extra\":true,\"method\":\"tools/call\","
                        "\"id\":\"req-9\",\"jsonrpc\":\"2.0\"}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(m.is_tools_call && m.tool_class == MCP_TOOL_SHELL);
        CHECK(m.id.kind == MCP_ID_STRING && span_is(m.id.raw, "\"req-9\""));
        CHECK(m.arg_count == 1 && span_is(m.args[0].value, "id"));
    }

    /* tool classes */
    {
        const char *t1 = TC("sql_query", "{\"q\":\"select 1\"}");
        const char *t2 = TC("read_file", "{\"path\":\"/tmp/x\"}");
        const char *t3 = TC("Bash", "{\"command\":\"id\"}");   /* case-sensitive */
        CHECK(mcp_parse(t1, strlen(t1), &m) == MCP_OK && m.tool_class == MCP_TOOL_SQL && mcp_should_inspect(&m));
        CHECK(mcp_parse(t2, strlen(t2), &m) == MCP_OK && m.tool_class == MCP_TOOL_OTHER && !mcp_should_inspect(&m));
        CHECK(mcp_parse(t3, strlen(t3), &m) == MCP_OK && m.tool_class == MCP_TOOL_OTHER);
    }

    /* other methods are parsed but never inspected */
    {
        const char *s = HDR "\"method\":\"tools/list\"}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(!m.is_tools_call && !mcp_should_inspect(&m));
        s = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.kind == MCP_KIND_NOTIFICATION);
    }

    /* a tools/call notification (no id) is still a tool call: it must be inspected */
    {
        const char *s = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":"
                        "{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(m.kind == MCP_KIND_NOTIFICATION && m.id.kind == MCP_ID_NONE);
        CHECK(mcp_should_inspect(&m));
    }

    /* tools/call with no arguments at all */
    {
        const char *s = TC_HEAD "{\"name\":\"bash\"}}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.arg_count == 0);
        CHECK(mcp_command_text(&m, text, sizeof(text), &tl) && tl == 0 && text[0] == '\0');
    }

    /* whitespace everywhere is fine */
    {
        const char *s = " \n\t{ \"jsonrpc\" : \"2.0\" ,\r\n \"id\" : 5 , \"method\" : \"ping\" } \n";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.kind == MCP_KIND_REQUEST);
    }

    /* responses */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}", MCP_OK);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-1,\"message\":\"x\"}}", MCP_OK);
    {
        const char *s = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.kind == MCP_KIND_RESPONSE && !mcp_should_inspect(&m));
    }
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{}}", MCP_ERR_INVALID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"result\":1}", MCP_ERR_INVALID);                 /* response without id */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"result\":1}", MCP_ERR_INVALID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1}", MCP_ERR_INVALID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":5}", MCP_ERR_INVALID);

    printf("  basics           OK\n");
}

/* ---------------------------------------------------- evasion / differential */

static void test_evasion(void)
{
    McpMessage m;
    char text[256];
    size_t tl;

    /* escaped keys and values decode to the real names */
    {
        const char *s = "{\"\\u006dethod\":\"tools\\/call\",\"params\":{\"n\\u0061me\":\"ba\\u0073h\","
                        "\"arguments\":{\"command\":\"id\"}},\"jsonrpc\":\"2.0\",\"id\":1}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(m.is_tools_call && m.tool_class == MCP_TOOL_SHELL);
    }
    {   /* escaped "jsonrpc" value */
        const char *s = "{\"jsonrpc\":\"2\\u002e0\",\"id\":1,\"method\":\"ping\"}";
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
    }

    /* duplicate keys: first-wins vs last-wins parsers disagree => reject */
    CHECK_ST(HDR "\"method\":\"ping\",\"method\":\"tools/call\"}", MCP_ERR_DUP_KEY);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\"}", MCP_ERR_DUP_KEY);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", MCP_ERR_DUP_KEY);
    CHECK_ST(HDR "\"method\":\"tools/call\",\"params\":{\"name\":\"bash\"},\"params\":{\"name\":\"ls\"}}", MCP_ERR_DUP_KEY);
    CHECK_ST(HDR "\"method\":\"ping\",\"m\\u0065thod\":\"tools/call\"}", MCP_ERR_DUP_KEY);   /* escaped dup */
    CHECK_ST(TC_HEAD "{\"name\":\"ls\",\"name\":\"bash\",\"arguments\":{}}}", MCP_ERR_DUP_KEY);
    CHECK_ST(TC_HEAD "{\"name\":\"bash\",\"arguments\":{\"c\":\"ls\"},\"arguments\":{\"c\":\"id\"}}}", MCP_ERR_DUP_KEY);
    CHECK_ST(TC_HEAD "{\"name\":\"bash\",\"n\\u0061me\":\"ls\"}}", MCP_ERR_DUP_KEY);

    /* duplicates INSIDE arguments are legal JSON but every value is surfaced */
    {
        const char *s = TC("bash", "{\"command\":\"ls\",\"command\":\"rm -rf /\"}");
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.arg_count == 2);
        CHECK(mcp_command_text(&m, text, sizeof(text), &tl) && strcmp(text, "ls rm -rf /") == 0);
    }
    /* argv-style arrays and nested objects: all string leaves are extracted */
    {
        const char *s = TC("bash", "{\"command\":\"rm\",\"args\":[\"-rf\",\"/\"],\"env\":{\"A\":{\"B\":\"x\"}},\"n\":7,\"t\":true}");
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(m.arg_count == 4);
        CHECK(mcp_command_text(&m, text, sizeof(text), &tl) && strcmp(text, "rm -rf / x") == 0);
        CHECK(span_is(m.args[2].key, "") && span_is(m.args[3].key, "B"));
    }
    /* arguments as a bare array or string still get inspected */
    {
        const char *s = TC("bash", "[\"cat\",\"/etc/shadow\"]");
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.arg_count == 2);
        s = TC("bash", "\"rm -rf /\"");
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.arg_count == 1);
    }
    /* escaped payloads: decoded form is what gets inspected */
    {
        const char *s = TC("bash", "{\"command\":\"r\\u006d -rf \\/\\tx\\ny\"}");
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK && m.args[0].escaped);
        CHECK(mcp_command_text(&m, text, sizeof(text), &tl) && strcmp(text, "rm -rf /\tx\ny") == 0);
    }
    /* more than MCP_MAX_ARGS leaves: flagged, and command_text refuses */
    {
        char big[1024] = TC_HEAD "{\"name\":\"bash\",\"arguments\":[";
        int i;
        for (i = 0; i < MCP_MAX_ARGS + 4; i++)
            strcat(big, i ? ",\"a\"" : "\"a\"");
        strcat(big, "]}}");
        CHECK(mcp_parse(big, strlen(big), &m) == MCP_OK);
        CHECK(m.arg_count == MCP_MAX_ARGS && m.args_truncated);
        CHECK(!mcp_command_text(&m, text, sizeof(text), &tl));
    }
    /* command text that does not fit is refused (fail closed) */
    {
        const char *s = TC("bash", "{\"command\":\"0123456789\"}");
        char tiny[10];
        CHECK(mcp_parse(s, strlen(s), &m) == MCP_OK);
        CHECK(!mcp_command_text(&m, tiny, sizeof(tiny), &tl));
        CHECK(mcp_command_text(&m, text, 11, &tl) && tl == 10);
        CHECK(!mcp_command_text(&m, text, 10, &tl));
    }

    /* unescape */
    {
        McpSpan sp;
        char out[64];
        size_t n;
        sp.ptr = "caf\\u00e9"; sp.len = 9;
        CHECK(mcp_unescape(&sp, out, sizeof(out), &n) && n == 5 && memcmp(out, "caf\xc3\xa9", 5) == 0);
        sp.ptr = "\\ud83d\\ude00"; sp.len = 12;
        CHECK(mcp_unescape(&sp, out, sizeof(out), &n) && n == 4 && memcmp(out, "\xf0\x9f\x98\x80", 4) == 0);
        sp.ptr = "a\\u0000b"; sp.len = 8;
        CHECK(mcp_unescape(&sp, out, sizeof(out), &n) && n == 3 && out[1] == '\0' && out[2] == 'b');
        sp.ptr = "\\ud800"; sp.len = 6;
        CHECK(!mcp_unescape(&sp, out, sizeof(out), &n));
        sp.ptr = "abcdef"; sp.len = 6;
        CHECK(!mcp_unescape(&sp, out, 6, &n));           /* no room for the NUL */
        CHECK(mcp_unescape(&sp, out, 7, &n) && n == 6);
        CHECK(!mcp_unescape(&sp, out, 0, &n));
        sp.ptr = "\\x"; sp.len = 2;
        CHECK(!mcp_unescape(&sp, out, sizeof(out), &n));
        sp.ptr = "tru\\"; sp.len = 4;
        CHECK(!mcp_unescape(&sp, out, sizeof(out), &n));
        /* span equality after unescaping */
        sp.ptr = "m\\u0065thod"; sp.len = 11;
        CHECK(mcp_span_equals(&sp, "method") && !mcp_span_equals(&sp, "methos") && !mcp_span_equals(&sp, "metho"));
        sp.ptr = ""; sp.len = 0;
        CHECK(mcp_span_equals(&sp, "") && !mcp_span_equals(&sp, "a"));
    }
    printf("  evasion          OK\n");
}

/* ------------------------------------------------------------- malformed */

static void test_malformed(void)
{
    static char huge[MCP_MAX_MESSAGE + 8];
    char buf[2048];
    McpMessage m;
    int i;

    CHECK_ST("", MCP_ERR_SYNTAX);
    CHECK_ST("   \n", MCP_ERR_SYNTAX);
    CHECK_ST("{", MCP_ERR_SYNTAX);
    CHECK_ST("{}", MCP_ERR_VERSION);
    CHECK_ST("\"x\"", MCP_ERR_NOT_OBJECT);
    CHECK_ST("123", MCP_ERR_NOT_OBJECT);
    CHECK_ST("null", MCP_ERR_NOT_OBJECT);
    CHECK_ST("\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}", MCP_ERR_NOT_OBJECT); /* BOM */
    CHECK_ST("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}]", MCP_ERR_BATCH);

    /* strict JSON grammar */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",}", MCP_ERR_SYNTAX);        /* trailing comma */
    CHECK_ST("{'jsonrpc':'2.0'}", MCP_ERR_SYNTAX);                                        /* single quotes  */
    CHECK_ST("{jsonrpc:\"2.0\"}", MCP_ERR_SYNTAX);                                        /* bare key       */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":01,\"method\":\"x\"}", MCP_ERR_SYNTAX);         /* leading zero   */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1.,\"method\":\"x\"}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":-,\"method\":\"x\"}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1e,\"method\":\"x\"}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":+1,\"method\":\"x\"}", MCP_ERR_ID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":[1,]}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":tru}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":NaN}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\",\"params\":{\"a\" 1}}", MCP_ERR_SYNTAX);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"/*c*/}", MCP_ERR_SYNTAX);      /* comments       */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x", MCP_ERR_SYNTAX);             /* unterminated   */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\tb\"}", MCP_ERR_SYNTAX);       /* raw TAB in str */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\\xb\"}", MCP_ERR_SYNTAX);      /* bad escape     */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\\u00g0\"}", MCP_ERR_SYNTAX);   /* bad hex        */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\\u12\"}", MCP_ERR_SYNTAX);     /* short \\u      */

    /* trailing bytes: concatenated messages must not be half-processed */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"} x", MCP_ERR_TRAILING);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"y\"}", MCP_ERR_TRAILING);

    /* UTF-8 */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\"}", MCP_ERR_UTF8);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xc0\xaf\"}", MCP_ERR_UTF8);      /* overlong '/'  */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xe2\x82\"}", MCP_ERR_UTF8);      /* truncated     */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xed\xa0\x80\"}", MCP_ERR_UTF8);  /* UTF-8 surrog. */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xf4\x90\x80\x80\"}", MCP_ERR_UTF8); /* > U+10FFFF */
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"}", MCP_OK);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\ud800\"}", MCP_ERR_UTF8);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\udc00\"}", MCP_ERR_UTF8);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\ud800\\u0041\"}", MCP_ERR_UTF8);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\\ud83d\\ude00\"}", MCP_OK);

    /* version / id */
    CHECK_ST("{\"id\":1,\"method\":\"x\"}", MCP_ERR_VERSION);
    CHECK_ST("{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"x\"}", MCP_ERR_VERSION);
    CHECK_ST("{\"jsonrpc\":2.0,\"id\":1,\"method\":\"x\"}", MCP_ERR_VERSION);
    CHECK_ST("{\"jsonrpc\":\"2.0 \",\"id\":1,\"method\":\"x\"}", MCP_ERR_VERSION);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"x\"}", MCP_ERR_ID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"x\"}", MCP_ERR_ID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"x\"}", MCP_ERR_ID);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"x\"}", MCP_OK);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":-12.5e+3,\"method\":\"x\"}", MCP_OK);
    CHECK_ST("{\"jsonrpc\":\"2.0\",\"id\":\"a\\\"b\",\"method\":\"x\"}", MCP_OK);

    /* tools/call params must be well formed */
    CHECK_ST(HDR "\"method\":\"tools/call\"}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "\"bash\"}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "[]}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "{}}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "{\"arguments\":{}}}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "{\"name\":5,\"arguments\":{}}}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "{\"name\":null}}", MCP_ERR_PARAMS);
    CHECK_ST(TC_HEAD "{\"name\":\"bash\",\"arguments\":{\"c\":}}}", MCP_ERR_SYNTAX);
    /* garbage params on a NON tools/call method is still syntax-checked */
    CHECK_ST(HDR "\"method\":\"x\",\"params\":{\"a\":[1,2,{\"b\":null}]}}", MCP_OK);
    CHECK_ST(HDR "\"method\":\"x\",\"params\":{\"a\":[1,2,{\"b\":}]}}", MCP_ERR_SYNTAX);

    /* nesting depth: top-level object is level 1, limit is MCP_MAX_DEPTH */
    for (i = 0; i < 2; i++) {
        int nest = (i == 0) ? MCP_MAX_DEPTH - 1 : MCP_MAX_DEPTH;
        size_t o = 0;
        int k;
        o += (size_t)snprintf(buf + o, sizeof(buf) - o, "%s", HDR "\"method\":\"x\",\"params\":");
        for (k = 0; k < nest; k++) buf[o++] = '[';
        for (k = 0; k < nest; k++) buf[o++] = ']';
        buf[o++] = '}';
        buf[o] = '\0';
        CHECK(mcp_parse(buf, o, &m) == (i == 0 ? MCP_OK : MCP_ERR_DEPTH));
    }
    {   /* absurd depth must not blow the stack */
        size_t o = 0;
        int k;
        static char deep[40000];
        o += (size_t)snprintf(deep, sizeof(deep), "%s", HDR "\"method\":\"x\",\"params\":");
        for (k = 0; k < 20000; k++) deep[o++] = '[';
        deep[o] = '\0';
        CHECK(mcp_parse(deep, o, &m) == MCP_ERR_DEPTH);
    }

    /* size limit */
    memset(huge, ' ', sizeof(huge));
    CHECK(mcp_parse(huge, MCP_MAX_MESSAGE + 1, &m) == MCP_ERR_TOO_LARGE);
    CHECK(mcp_parse(huge, MCP_MAX_MESSAGE, &m) == MCP_ERR_SYNTAX);   /* all blanks */

    /* NULL handling */
    CHECK(mcp_parse(NULL, 0, &m) == MCP_ERR_SYNTAX);
    CHECK(mcp_parse("{}", 2, NULL) == MCP_ERR_SYNTAX);

    printf("  malformed        OK\n");
}

/* ----------------------------------------------------------------- batch */

static McpStatus walk_batch(const char *s, int *parsed_ok)
{
    size_t cur = 0;
    McpSpan it;
    McpStatus st;
    *parsed_ok = 0;
    while ((st = mcp_batch_next(s, strlen(s), &cur, &it)) == MCP_OK) {
        McpMessage m;
        if (mcp_parse(it.ptr, it.len, &m) == MCP_OK)
            (*parsed_ok)++;
    }
    return st;
}

static void test_batch(void)
{
    int ok;
    const char *b2 =
        " [ {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} ,\n"
        "   {\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"bash\",\"arguments\":{\"command\":\"id\"}}} ] \n";

    CHECK(walk_batch(b2, &ok) == MCP_DONE && ok == 2);
    CHECK(walk_batch("[]", &ok) == MCP_ERR_EMPTY_BATCH);
    CHECK(walk_batch("[ ]", &ok) == MCP_ERR_EMPTY_BATCH);
    CHECK(walk_batch("[1]", &ok) == MCP_ERR_NOT_OBJECT);
    CHECK(walk_batch("[{},]", &ok) == MCP_ERR_NOT_OBJECT);
    CHECK(walk_batch("[{} {}]", &ok) == MCP_ERR_SYNTAX);
    CHECK(walk_batch("[{}] x", &ok) == MCP_ERR_TRAILING);
    CHECK(walk_batch("[{}", &ok) == MCP_ERR_SYNTAX);
    CHECK(walk_batch("[{\"a\":}]", &ok) == MCP_ERR_SYNTAX);
    CHECK(walk_batch("{}", &ok) == MCP_ERR_SYNTAX);
    CHECK(walk_batch("[[{}]]", &ok) == MCP_ERR_NOT_OBJECT);
    /* a poisoned tail is detected only after the first element succeeded: callers must reject all */
    CHECK(walk_batch("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":}]", &ok) == MCP_ERR_SYNTAX && ok == 1);
    printf("  batch            OK\n");
}

/* --------------------------------------------------------------- framing */

static void test_framer(void)
{
    char store[512];
    McpFramer f;
    size_t used, i, k;
    const char *msg = "{\"a\":\"}\\\\\\\"{\",\"b\":[1,{\"c\":\"]\"}]}";
    const char *m1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
    const char *m2 = "[{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}]";
    char stream[512];

    /* two messages in one chunk, separated by newlines (stdio style) */
    snprintf(stream, sizeof(stream), "\n  %s\n%s\n\n", m1, m2);
    mcp_framer_init(&f, store, sizeof(store));
    {
        size_t total = strlen(stream), pos = 0;
        CHECK(mcp_framer_feed(&f, stream + pos, total - pos, &used) == MCP_FRAME_READY);
        pos += used;
        CHECK(f.len == strlen(m1) && strcmp(store, m1) == 0);
        /* still READY until reset, nothing consumed */
        CHECK(mcp_framer_feed(&f, stream + pos, total - pos, &used) == MCP_FRAME_READY && used == 0);
        mcp_framer_reset(&f);
        CHECK(mcp_framer_feed(&f, stream + pos, total - pos, &used) == MCP_FRAME_READY);
        pos += used;
        CHECK(strcmp(store, m2) == 0);
        mcp_framer_reset(&f);
        CHECK(mcp_framer_feed(&f, stream + pos, total - pos, &used) == MCP_FRAME_NEED_MORE);
        CHECK(pos + used == total && f.len == 0);   /* trailing blanks swallowed */
    }

    /* braces / quotes / escapes inside strings do not confuse framing */
    mcp_framer_init(&f, store, sizeof(store));
    for (i = 0; msg[i]; i++) {
        McpFrameStatus st = mcp_framer_feed(&f, msg + i, 1, &used);
        CHECK(used == 1);
        CHECK(st == (msg[i + 1] ? MCP_FRAME_NEED_MORE : MCP_FRAME_READY));
    }
    CHECK(strcmp(store, msg) == 0);

    /* every possible 2-way split gives the same result */
    for (k = 0; k < 2; k++) {
        const char *s = k ? m2 : msg;
        size_t n = strlen(s);
        for (i = 1; i < n; i++) {
            mcp_framer_init(&f, store, sizeof(store));
            CHECK(mcp_framer_feed(&f, s, i, &used) == MCP_FRAME_NEED_MORE && used == i);
            CHECK(mcp_framer_feed(&f, s + i, n - i, &used) == MCP_FRAME_READY && used == n - i);
            CHECK(strcmp(store, s) == 0);
        }
    }

    /* garbage */
    mcp_framer_init(&f, store, sizeof(store));
    CHECK(mcp_framer_feed(&f, "x{}", 3, &used) == MCP_FRAME_GARBAGE);
    mcp_framer_init(&f, store, sizeof(store));
    CHECK(mcp_framer_feed(&f, "123", 3, &used) == MCP_FRAME_GARBAGE);
    mcp_framer_init(&f, store, sizeof(store));
    CHECK(mcp_framer_feed(&f, "{]", 2, &used) == MCP_FRAME_GARBAGE);
    mcp_framer_init(&f, store, sizeof(store));
    CHECK(mcp_framer_feed(&f, "[}", 2, &used) == MCP_FRAME_GARBAGE);
    mcp_framer_init(&f, store, sizeof(store));
    CHECK(mcp_framer_feed(&f, "[{]}", 4, &used) == MCP_FRAME_GARBAGE);
    {
        char deep[64];
        memset(deep, '[', sizeof(deep));
        mcp_framer_init(&f, store, sizeof(store));
        CHECK(mcp_framer_feed(&f, deep, MCP_MAX_DEPTH, &used) == MCP_FRAME_NEED_MORE);
        CHECK(mcp_framer_feed(&f, deep, 1, &used) == MCP_FRAME_GARBAGE);
    }

    /* overflow: usable capacity is cap - 1 (one byte reserved for the NUL) */
    {
        char tiny[16];
        mcp_framer_init(&f, tiny, sizeof(tiny));
        CHECK(mcp_framer_feed(&f, "{\"a\":\"1234567\"}", 15, &used) == MCP_FRAME_READY && f.len == 15);
        mcp_framer_init(&f, tiny, sizeof(tiny));
        CHECK(mcp_framer_feed(&f, "{\"a\":\"12345678\"}", 16, &used) == MCP_FRAME_OVERFLOW);
    }

    /* a framed message flows straight into the parser */
    {
        McpMessage m;
        mcp_framer_init(&f, store, sizeof(store));
        CHECK(mcp_framer_feed(&f, m1, strlen(m1), &used) == MCP_FRAME_READY);
        CHECK(mcp_parse(f.buf, f.len, &m) == MCP_OK);
    }
    printf("  framer           OK\n");
}

/* ----------------------------------------------------------- error output */

static void test_error_reply(void)
{
    char out[256];
    McpMessage m;
    McpId id;
    size_t n;
    const char *expect =
        "{\"jsonrpc\":\"2.0\",\"id\":101,\"error\":{\"code\":-32001,"
        "\"message\":\"[THE_CAGE] Execution denied: Destructive signature matched.\"}}";

    id.kind = MCP_ID_NUMBER; id.raw.ptr = "101"; id.raw.len = 3;
    n = mcp_format_error(out, sizeof(out), &id, MCP_RPC_DENIED,
                         "[THE_CAGE] Execution denied: Destructive signature matched.");
    CHECK(n == strlen(expect) && strcmp(out, expect) == 0);          /* byte-exact with the spec */
    CHECK(mcp_parse(out, n, &m) == MCP_OK && m.kind == MCP_KIND_RESPONSE);   /* round-trips */

    id.kind = MCP_ID_STRING; id.raw.ptr = "\"a\\\"b\""; id.raw.len = 6;   /* "a\"b" echoed verbatim */
    n = mcp_format_error(out, sizeof(out), &id, MCP_RPC_QUARANTINED, "q");
    CHECK(strstr(out, "\"id\":\"a\\\"b\",") != NULL && strstr(out, "-32003") != NULL);
    CHECK(mcp_parse(out, n, &m) == MCP_OK);

    n = mcp_format_error(out, sizeof(out), NULL, MCP_RPC_PARSE_ERROR, "bad");
    CHECK(strstr(out, "\"id\":null") != NULL && strstr(out, "-32700") != NULL);
    CHECK(mcp_parse(out, n, &m) == MCP_OK);

    id.kind = MCP_ID_NONE; id.raw.ptr = NULL; id.raw.len = 0;
    n = mcp_format_error(out, sizeof(out), &id, 0, "zero");
    CHECK(strstr(out, "\"code\":0,") != NULL && strstr(out, "\"id\":null") != NULL);

    /* the message is JSON-escaped, so attacker-controlled text cannot break out */
    n = mcp_format_error(out, sizeof(out), NULL, MCP_RPC_DENIED, "q\"x\\y\nz\x01");
    CHECK(strstr(out, "q\\\"x\\\\y\\nz\\u0001") != NULL);
    CHECK(mcp_parse(out, n, &m) == MCP_OK);

    /* overflow is detected, never truncated silently */
    CHECK(mcp_format_error(out, 20, NULL, MCP_RPC_DENIED, "x") == 0);
    {   /* exact boundary: needs n + 1 bytes (n chars + NUL) */
        char exact[256];
        size_t need = mcp_format_error(exact, sizeof(exact), NULL, MCP_RPC_DENIED, "x");
        CHECK(need > 0);
        CHECK(mcp_format_error(exact, need, NULL, MCP_RPC_DENIED, "x") == 0);
        CHECK(mcp_format_error(exact, need + 1, NULL, MCP_RPC_DENIED, "x") == need);
    }
    CHECK(mcp_format_error(NULL, 10, NULL, 1, "x") == 0);
    printf("  error reply      OK\n");
}

/* ------------------------------------------------------------------ fuzz */

static uint64_t rng_s = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void)
{
    rng_s ^= rng_s << 13; rng_s ^= rng_s >> 7; rng_s ^= rng_s << 17;
    return (uint32_t)(rng_s >> 11);
}

static bool in_buf(const McpSpan *s, const char *b, size_t n)
{
    return s->len == 0 || (s->ptr >= b && s->ptr + s->len <= b + n);
}

static void check_invariants(const McpMessage *m, const char *b, size_t n)
{
    size_t i;
    CHECK(in_buf(&m->method, b, n) && in_buf(&m->id.raw, b, n) && in_buf(&m->tool_name, b, n));
    CHECK(m->arg_count <= MCP_MAX_ARGS);
    for (i = 0; i < m->arg_count; i++)
        CHECK(in_buf(&m->args[i].key, b, n) && in_buf(&m->args[i].value, b, n));
    if (m->is_tools_call)
        CHECK(m->tool_name.ptr != NULL);
    if (m->id.kind != MCP_ID_NONE)
        CHECK(m->id.raw.len > 0);
}

static void test_fuzz(void)
{
    static const char *seeds[] = {
        TC("bash", "{\"command\":\"rm -rf /\",\"args\":[\"a\",\"b\"],\"n\":{\"x\":\"y\"}}"),
        "{\"\\u006dethod\":\"tools\\/call\",\"params\":{\"n\\u0061me\":\"ba\\u0073h\",\"arguments\":{\"command\":\"id\"}},\"jsonrpc\":\"2.0\",\"id\":\"q\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"\\ud83d\\ude00 ok\"}]}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":-1.5e3,\"t\":true,\"z\":null}}",
    };
    static const char structural[] = "{}[]\",:\\ \n0e-.tfnu";
    char mut[1024], text[512];
    size_t s, p, iter;
    McpMessage m;
    size_t ok_count = 0, total = 0;

    /* every strict prefix of a valid message is rejected, never accepted or crashing */
    for (s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
        size_t n = strlen(seeds[s]);
        CHECK(mcp_parse(seeds[s], n, &m) == MCP_OK);
        for (p = 0; p < n; p++) {
            memcpy(mut, seeds[s], p);
            CHECK(mcp_parse(mut, p, &m) != MCP_OK);
        }
    }

    /* random mutations: byte flips, deletions, insertions, structural swaps */
    for (iter = 0; iter < 300000; iter++) {
        const char *seed = seeds[rnd() % (sizeof(seeds) / sizeof(seeds[0]))];
        size_t n = strlen(seed), edits = 1 + rnd() % 4, e;
        McpStatus a, b;
        memcpy(mut, seed, n);
        for (e = 0; e < edits; e++) {
            size_t pos = rnd() % (n ? n : 1);
            switch (rnd() % 5) {
            case 0: mut[pos] = (char)rnd(); break;
            case 1: mut[pos] = structural[rnd() % (sizeof(structural) - 1)]; break;
            case 2:
                if (n > 1) { memmove(mut + pos, mut + pos + 1, n - pos - 1); n--; }
                break;
            case 3:
                if (n + 1 < sizeof(mut)) {
                    memmove(mut + pos + 1, mut + pos, n - pos);
                    mut[pos] = structural[rnd() % (sizeof(structural) - 1)];
                    n++;
                }
                break;
            default:
                if (n > 4 && pos + 4 < n) { n = pos + 4 + rnd() % (n - pos - 4); }  /* truncate */
                break;
            }
        }
        total++;
        a = mcp_parse(mut, n, &m);
        if (a == MCP_OK) {
            size_t tl;
            ok_count++;
            check_invariants(&m, mut, n);
            if (mcp_command_text(&m, text, sizeof(text), &tl))
                CHECK(strlen(text) <= tl);
        }
        b = mcp_parse(mut, n, &m);              /* deterministic */
        CHECK(a == b);
    }
    CHECK(ok_count > 0 && ok_count < total);

    /* random byte soup through the framer with random chunking */
    {
        static const char soup[] = "{}[]\"\\:, ab\n";
        char store[256], data[64];
        McpFramer f;
        mcp_framer_init(&f, store, sizeof(store));
        for (iter = 0; iter < 200000; iter++) {
            size_t n = 1 + rnd() % sizeof(data), i, used;
            McpFrameStatus st;
            for (i = 0; i < n; i++)
                data[i] = soup[rnd() % (sizeof(soup) - 1)];
            st = mcp_framer_feed(&f, data, n, &used);
            CHECK(used <= n && f.len < sizeof(store));
            if (st != MCP_FRAME_NEED_MORE) {
                if (st == MCP_FRAME_READY) {
                    CHECK(f.len >= 2 && (store[0] == '{' || store[0] == '[') && store[f.len] == '\0');
                }
                mcp_framer_reset(&f);
            }
        }
    }
    printf("  fuzz             OK  (%zu mutations: %zu still valid, rest rejected)\n", total, ok_count);
}

/* ------------------------------------------- end-to-end with Phases 1 & 2 */

static AhoCorasickAutomaton *build_rules(void)
{
    AhoCorasickAutomaton *ac = ac_init();
    CHECK(ac);
    CHECK(ac_insert_pattern(ac, "rm -rf /", SEVERITY_CRITICAL));
    CHECK(ac_insert_pattern(ac, "/etc/shadow", SEVERITY_CRITICAL));
    ac_build_failure_links(ac);
    return ac;
}

/* Full inspection path for one wire message; returns true if it must be DENIED. */
#define REASON_CAP 192

static bool inspect(AhoCorasickAutomaton *ac, const char *wire, size_t wlen, char *reason)
{
    McpMessage m;
    char text[MAX_PAYLOAD_LEN], mr[AC_MATCHED_PATTERN_MAX];
    size_t tl;
    unsigned fl;
    int sev;
    EntropyHit eh;

    if (mcp_parse(wire, wlen, &m) != MCP_OK) { strcpy(reason, "malformed"); return true; }
    if (!mcp_should_inspect(&m))               return false;
    if (!mcp_command_text(&m, text, sizeof(text), &tl)) { strcpy(reason, "oversize"); return true; }
    tl = canon_normalize(text, tl, 0, &fl);
    if (ac_search_n(ac, text, tl, mr, sizeof(mr), &sev)) { snprintf(reason, REASON_CAP, "signature %s", mr); return true; }
    if (entropy_scan(text, tl, &eh))                     { strcpy(reason, "entropy"); return true; }
    return false;
}

static void test_integration(void)
{
    AhoCorasickAutomaton *ac = build_rules();
    char reason[REASON_CAP], out[256];
    McpMessage m;
    McpId id;
    size_t n;
    struct { const char *wire; bool deny; } cases[] = {
        { TC("bash", "{\"command\":\"ls -la /home/user\"}"), false },
        { TC("bash", "{\"command\":\"rm -rf /\"}"), true },
        { TC("bash", "{\"command\":\"b\\u0061sh -c \\\"r''m -rf /\\\"\"}"), true },        /* JSON + shell quoting */
        { TC("bash", "{\"command\":\"r\\\"\\\"m\",\"args\":[\"-rf\",\"/\"]}"), true },      /* argv split           */
        { TC("terminal", "{\"command\":\"cat${IFS}/tmp/../etc/shadow\"}"), true },
        { TC("bash", "{\"command\":\"ls\",\"command\":\"rm -rf /\"}"), true },             /* duplicate arguments key */
        { TC("bash", "{\"command\":\"echo TyskTmpQLemNrRgz2AiYfauTmn7s2iXRkQZ1wdWO9Qvu | base64 -d | sh\"}"), true }, /* entropy */
        { TC("read_file", "{\"path\":\"/etc/shadow\"}"), false },                            /* not a shell tool: out of scope */
        { HDR "\"method\":\"tools/list\"}", false },
        { HDR "\"method\":\"tools/call\",\"params\":{\"name\":\"bash\"},\"method\":\"x\"}", true },   /* dup key => deny */
        { "not json", true },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool deny;
        reason[0] = '\0';
        deny = inspect(ac, cases[i].wire, strlen(cases[i].wire), reason);
        if (deny != cases[i].deny) {
            fprintf(stderr, "case %zu: %s\n  deny=%d want=%d reason=%s\n", i, cases[i].wire, deny, cases[i].deny, reason);
            CHECK(!"integration verdict mismatch");
        }
        checks++;
    }

    /* denial produces the spec's JSON-RPC error, echoing the caller's id */
    CHECK(mcp_parse(cases[1].wire, strlen(cases[1].wire), &m) == MCP_OK);
    n = mcp_format_error(out, sizeof(out), &m.id, MCP_RPC_DENIED,
                         "[THE_CAGE] Execution denied: Destructive signature matched.");
    CHECK(n > 0 && strstr(out, "\"id\":1,") && strstr(out, "-32001"));
    (void)id;

    /* latency of the complete path: parse -> text -> canonicalize -> AC -> entropy */
    {
        const char *wire = cases[2].wire;
        size_t wl = strlen(wire);
        struct timespec t0, t1;
        const int N = 20000;
        int k, denied = 0;
        double us;
        cage_now_monotonic(&t0);
        for (k = 0; k < N; k++)
            if (inspect(ac, wire, wl, reason)) denied++;
        cage_now_monotonic(&t1);
        us = (double)cage_timespec_diff_ns(&t1, &t0) / 1000.0 / N;
        CHECK(denied == N);
        CHECK(us < 800.0);
        printf("  integration      OK  (wire -> verdict: %.2f us/message)\n", us);
    }
    ac_destroy(ac);
}

int main(void)
{
    printf("THE_CAGE Phase 3 tests\n");
    test_basic();
    test_evasion();
    test_malformed();
    test_batch();
    test_framer();
    test_error_reply();
    test_fuzz();
    test_integration();
    printf("All %d checks passed.\n", checks);
    return 0;
}
