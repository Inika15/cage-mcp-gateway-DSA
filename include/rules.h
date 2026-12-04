#ifndef RULES_H
#define RULES_H

#include <stdbool.h>
#include <stddef.h>

#include "aho_corasick.h"

/*
 * Rule files: plain text, one rule per line.
 *
 *     # comment (also allowed after a blank line)
 *     <severity> <pattern>
 *
 * severity: 1 | 2 | 3  or  W | S | C   (Warning / Suspicious / Critical)
 * pattern : the rest of the line, matched byte-for-byte as a SUBSTRING of the
 *           canonicalized command (case-sensitive). Leading/trailing blanks are
 *           trimmed; wrap the pattern in double quotes to keep them, e.g.
 *               C "rm -rf / "
 *           No escapes are interpreted inside quotes.
 *
 * Because matching is by substring, a rule also fires inside longer words and
 * paths ("rm -rf /" matches "rm -rf /tmp/x"). The server searches each command
 * with ONE TRAILING BLANK appended, so a quoted pattern ending in a blank
 * ("rm -rf / ") anchors at the end of the command and avoids that false match.
 * SQL tool calls are lower-cased before matching, so SQL rules must be
 * lower-case.
 */

typedef struct {
    size_t files;      /* files loaded                          */
    size_t patterns;   /* patterns accepted (after duplicates)  */
    size_t rejected;   /* malformed lines skipped               */
} RulesStats;

/*
 * Load one rule file into `ac` (before ac_build_failure_links). Malformed
 * lines are reported on stderr with file:line and skipped; they never abort
 * the load. Returns false only if the file cannot be opened or on OOM.
 */
bool rules_load_file(AhoCorasickAutomaton *ac, const char *path, RulesStats *stats);

/* Load every "*.txt" file in a directory (sorted by name for determinism). */
bool rules_load_dir(AhoCorasickAutomaton *ac, const char *dir, RulesStats *stats);

/*
 * Parse one line (exposed for tests). Returns 1 if a rule was produced,
 * 0 for blank/comment lines, -1 for a malformed line. `pattern` must hold at
 * least `cap` bytes.
 */
int rules_parse_line(const char *line, int *severity, char *pattern, size_t cap);

#endif
