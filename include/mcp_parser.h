#ifndef MCP_PARSER_H
#define MCP_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Zero-allocation, zero-copy JSON-RPC 2.0 / MCP message parser.
 *
 * Everything the parser reports is a McpSpan pointing INTO the caller's
 * input buffer (the buffer must outlive the McpMessage). Nothing is
 * malloc'd; all state lives in caller-provided structs.
 *
 * Security model: the Cage must see exactly what the downstream tool will
 * see, so the parser is deliberately STRICT and fails closed:
 *   - strict RFC 8259 grammar (no trailing commas, no comments, no single
 *     quotes, no leading zeros, no raw control characters in strings)
 *   - invalid UTF-8 and unpaired \u surrogates are rejected
 *   - JSON object keys are compared AFTER unescaping, so "method" is
 *     "method"
 *   - duplicate top-level / params keys that the Cage relies on are rejected
 *     (parsers disagree on first-wins vs last-wins)
 *   - inside `arguments`, EVERY string leaf is extracted (duplicates,
 *     nested objects and argv-style arrays included), so no value can hide
 *   - nesting depth, message size and extracted-argument count are bounded
 */

#define MCP_MAX_MESSAGE 65536  /* largest message accepted/framed, bytes   */
#define MCP_MAX_DEPTH   32     /* maximum JSON nesting                     */
#define MCP_MAX_ARGS    16     /* string leaves extracted from `arguments` */

/* JSON-RPC / Cage error codes */
#define MCP_RPC_PARSE_ERROR      (-32700)
#define MCP_RPC_INVALID_REQUEST  (-32600)
#define MCP_RPC_DENIED           (-32001) /* "Execution denied" (spec)    */
#define MCP_RPC_RATE_LIMITED     (-32002)
#define MCP_RPC_QUARANTINED      (-32003)
#define MCP_RPC_BUSY             (-32004) /* ingress queue full           */

typedef struct {
    const char *ptr;
    size_t      len;
} McpSpan;

typedef enum {
    MCP_OK = 0,
    MCP_DONE,              /* batch iteration finished (not an error)   */
    MCP_ERR_SYNTAX,
    MCP_ERR_UTF8,
    MCP_ERR_DEPTH,
    MCP_ERR_TOO_LARGE,
    MCP_ERR_NOT_OBJECT,
    MCP_ERR_BATCH,         /* top-level array: use mcp_batch_next()     */
    MCP_ERR_EMPTY_BATCH,
    MCP_ERR_TRAILING,      /* bytes after the closing brace             */
    MCP_ERR_DUP_KEY,
    MCP_ERR_VERSION,       /* "jsonrpc" missing or not exactly "2.0"    */
    MCP_ERR_ID,            /* id is not a string / number / null        */
    MCP_ERR_INVALID,       /* neither request nor response              */
    MCP_ERR_PARAMS         /* tools/call with malformed params          */
} McpStatus;

const char *mcp_status_str(McpStatus s);

typedef enum { MCP_ID_NONE = 0, MCP_ID_NULL, MCP_ID_NUMBER, MCP_ID_STRING } McpIdKind;

typedef struct {
    McpIdKind kind;
    McpSpan   raw;   /* verbatim token (string ids INCLUDE their quotes) */
} McpId;

typedef enum {
    MCP_KIND_REQUEST = 0,   /* method + id                               */
    MCP_KIND_NOTIFICATION,  /* method, no id (no response possible)      */
    MCP_KIND_RESPONSE       /* result / error: server -> client traffic  */
} McpKind;

typedef enum {
    MCP_TOOL_OTHER = 0,
    MCP_TOOL_SHELL,         /* execute_command, bash, terminal, run_command, shell, exec */
    MCP_TOOL_SQL            /* sql_query, query_db                       */
} McpToolClass;

typedef struct {
    McpSpan key;            /* raw (still JSON-escaped) key; may be empty */
    McpSpan value;          /* raw string content, quotes excluded        */
    bool    escaped;        /* value contains backslash escapes           */
} McpArg;

typedef struct {
    McpKind      kind;
    McpId        id;
    McpSpan      method;        /* raw (JSON-escaped) method name            */
    bool         is_tools_call;
    McpSpan      tool_name;     /* raw params.name                           */
    McpToolClass tool_class;
    McpArg       args[MCP_MAX_ARGS];
    size_t       arg_count;
    bool         args_truncated;/* more than MCP_MAX_ARGS string leaves      */
} McpMessage;

/*
 * Parse one complete JSON-RPC message. On failure the McpMessage contents
 * are unspecified and the message MUST be rejected (fail closed).
 * A top-level array returns MCP_ERR_BATCH; iterate it with mcp_batch_next().
 */
McpStatus mcp_parse(const char *buf, size_t len, McpMessage *msg);

/*
 * Iterate the elements of a top-level JSON array. Start with *cursor = 0.
 * Each MCP_OK yields the span of one element (an object) to hand to
 * mcp_parse(). MCP_DONE means the array ended cleanly.
 *
 * Callers must walk the WHOLE batch (iterate to MCP_DONE and parse every
 * element) before forwarding anything: a malformed tail must not let the
 * earlier elements through. Any error => reject the entire batch.
 */
McpStatus mcp_batch_next(const char *buf, size_t len, size_t *cursor, McpSpan *item);

/*
 * Tool names the Cage treats as executors. mcp_parse() classifies with the
 * built-in table (execute_command, bash, terminal, run_command, shell, exec ->
 * shell; sql_query, query_db -> SQL). A deployment can replace it with a
 * McpToolSet and re-classify after parsing:
 *
 *     msg.tool_class = mcp_toolset_classify(&set, &msg.tool_name);
 *
 * The lookup is a short linear scan over at most MCP_TOOLSET_MAX names, so it
 * stays deterministic and fast.
 */
#define MCP_TOOLSET_MAX 32

typedef struct {
    size_t n;
    struct { char name[48]; McpToolClass cls; } e[MCP_TOOLSET_MAX];
} McpToolSet;

void mcp_toolset_default(McpToolSet *ts);

/* "bash,run_cmd,query_db:sql" - comma-separated names, optional ":shell" / ":sql"
 * suffix (default shell). Replaces the whole set. False on any syntax error
 * (the set is left unchanged). */
bool mcp_toolset_parse(McpToolSet *ts, const char *spec);

McpToolClass mcp_toolset_classify(const McpToolSet *ts, const McpSpan *name);

/* True when the Cage must inspect this message (tools/call on a shell/SQL tool). */
bool mcp_should_inspect(const McpMessage *msg);

/* Compare a raw (escaped) span to a literal AFTER JSON-unescaping it. */
bool mcp_span_equals(const McpSpan *raw, const char *literal);

/*
 * Decode JSON escapes of `raw` into out (UTF-8, NUL-terminated; embedded
 * NULs from \u0000 are preserved and counted in *out_len). Returns false if
 * `cap` is too small (a decoded string is never longer than its raw form,
 * so raw->len + 1 always suffices) or the escapes are malformed.
 */
bool mcp_unescape(const McpSpan *raw, char *out, size_t cap, size_t *out_len);

/*
 * Build the text to inspect: every extracted argument string, unescaped and
 * joined with single spaces (so ["rm","-rf","/"] becomes "rm -rf /").
 * Returns false if it does not fit in `cap`, or if msg->args_truncated is
 * set (part of the command would be invisible). Callers must treat false
 * as a policy violation and deny the call.
 */
bool mcp_command_text(const McpMessage *msg, char *out, size_t cap, size_t *out_len);

/*
 * Write a JSON-RPC error response (no trailing newline), e.g.
 *   {"jsonrpc":"2.0","id":101,"error":{"code":-32001,"message":"..."}}
 * `id` may be NULL / MCP_ID_NONE (emits null). Returns the length written,
 * or 0 if `cap` is too small. The message is JSON-escaped.
 */
size_t mcp_format_error(char *out, size_t cap, const McpId *id, int code,
                        const char *message);

/* ------------------------------------------------------------- framing */

/*
 * Incremental message framer for stdio / socket streams: feed arbitrary
 * chunks, get complete top-level JSON values back. It is string-aware
 * ("}" inside a string does not end a message), checks bracket pairing, and
 * tolerates any whitespace (including newlines) between messages. Storage
 * is caller-provided.
 */
typedef enum {
    MCP_FRAME_NEED_MORE = 0,
    MCP_FRAME_READY,     /* f->buf[0..f->len) holds one complete message   */
    MCP_FRAME_OVERFLOW,  /* message larger than the storage                */
    MCP_FRAME_GARBAGE    /* not JSON framing (bad start, mismatched or too
                            deeply nested brackets): drop the connection   */
} McpFrameStatus;

typedef struct {
    char    *buf;
    size_t   cap;
    size_t   len;
    uint32_t arr_stack;   /* bit i set => nesting level i is an array */
    int      depth;
    bool     in_string;
    bool     escape;
    bool     started;
} McpFramer;

void mcp_framer_init(McpFramer *f, char *storage, size_t cap);
void mcp_framer_reset(McpFramer *f);   /* call after consuming a READY message */

/*
 * Consume bytes from data[0..n). Stops right after a complete message so
 * the caller can feed the remainder again; *consumed reports how many bytes
 * were used. On OVERFLOW / GARBAGE the framer must be reset (or the
 * connection dropped) before further use.
 */
McpFrameStatus mcp_framer_feed(McpFramer *f, const char *data, size_t n,
                               size_t *consumed);

#endif
