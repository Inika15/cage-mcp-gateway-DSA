#ifndef CANONICALIZER_H
#define CANONICALIZER_H

#include <stdbool.h>
#include <stddef.h>

/*
 * Lexical shell canonicalization (anti-evasion pipeline).
 *
 * Rewrites a command line IN PLACE into a canonical form that a substring /
 * Aho-Corasick matcher can reason about. No heap allocation is performed and
 * the output is never longer than the input.
 *
 *   1. Quote / escape removal   r""m 'rm' r\m          -> rm
 *      ANSI-C quoting           $'\x72\x6d'            -> rm
 *      Empty expansions         c$@at  c${9}at         -> cat
 *      IFS tricks               cat${IFS}x  cat$IFS$9x -> cat x
 *      Whitespace squeeze       tabs / runs / newlines -> single ' ' (';' for \n)
 *   2. Interpreter unwrapping   bash -c "X"  sh -lc 'X'  eval "X"  -> X
 *      (also behind sudo/env/exec/nohup/..., and after ; | & ( `)
 *      Steps 1-2 repeat so nested quoting (bash -c "bash -c '...'") is peeled.
 *   3. Path collapsing          /tmp/../etc//./shadow  -> /etc/shadow
 *      (pure string arithmetic, never touches the filesystem)
 *
 * Shell variables, command substitution and brace expansion cannot be
 * resolved statically. They are left untouched and reported through
 * CANON_FLAG_DYNAMIC / CANON_FLAG_BRACE so the caller can apply a stricter
 * policy to payloads it cannot fully reduce.
 */

/* Evasion / transformation indicators reported by canon_normalize(). */
#define CANON_FLAG_QUOTES   0x0001u /* quote characters removed                  */
#define CANON_FLAG_ESCAPES  0x0002u /* backslash escapes removed                 */
#define CANON_FLAG_IFS      0x0004u /* $IFS / ${IFS} used as a separator         */
#define CANON_FLAG_ANSI_C   0x0008u /* $'...' ANSI-C quoting decoded             */
#define CANON_FLAG_EMPTY    0x0010u /* $@ $* $1..$9 empty-expansion splicing     */
#define CANON_FLAG_WRAPPER  0x0020u /* bash -c / eval wrapper removed            */
#define CANON_FLAG_PATH     0x0040u /* a ".." path segment was resolved          */
#define CANON_FLAG_NUL      0x0080u /* embedded NUL bytes dropped                */
#define CANON_FLAG_DYNAMIC  0x0100u /* $var, $(..) or `..` remains unresolved    */
#define CANON_FLAG_BRACE    0x0200u /* {a,b} brace expansion remains             */
#define CANON_FLAG_DEEP     0x0400u /* quoted wrapper nesting needed more than
                                       CANON_MAX_DEPTH re-tokenize passes        */

/* Options */
#define CANON_OPT_LOWERCASE 0x0001u /* ASCII-fold to lower case (use for SQL)    */

#define CANON_MAX_DEPTH 8

/*
 * Canonicalize buf[0..len) in place. `buf` must have capacity for len + 1
 * bytes; the result is NUL-terminated. Returns the new length.
 * `flags_out` (may be NULL) receives a bitmask of CANON_FLAG_* values.
 */
size_t canon_normalize(char *buf, size_t len, unsigned opts, unsigned *flags_out);

/*
 * Small threat-score contribution for evasion techniques that have almost no
 * legitimate use in an AI-issued command ($IFS splicing, ANSI-C quoting,
 * empty-expansion splicing, NUL bytes, runaway nesting). Ordinary quoting,
 * wrappers and variables score 0 so benign commands are never penalised.
 */
int canon_threat_weight(unsigned flags);

#endif
