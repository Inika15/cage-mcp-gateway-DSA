#ifndef AHO_CORASICK_H
#define AHO_CORASICK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ALPHABET_SIZE 256
#define AC_MATCHED_PATTERN_MAX 128 /* min buffer size for ac_search() output */
#define AC_SEVERITY_MAX 3          /* highest severity; search stops early on it */

typedef struct OutputNode {
    char *pattern;
    int severity; /* 1 = Warning, 2 = Suspicious, 3 = Critical */
    struct OutputNode *next;
} OutputNode;

/*
 * Nodes are addressed by index (0 = root). While patterns are being inserted
 * the trie is a compact first-child / next-sibling list; ac_build_failure_links()
 * then compiles it into a flat DFA whose rows are indexed by BYTE CLASS (all
 * bytes that never occur in any pattern share class 0), so the table costs
 * nodes x (distinct pattern bytes + 1) x 4 bytes instead of nodes x 256 x 8,
 * while search still does exactly one table lookup per input byte.
 */
typedef struct {
    uint32_t first_child;   /* 0 = none (the root is never anyone's child) */
    uint32_t next_sibling;  /* 0 = none                                    */
    uint32_t fail;          /* longest proper suffix node (after build)    */
    uint32_t dict;          /* nearest fail-ancestor with output, 0 = none */
    OutputNode *output;
    unsigned char ch;       /* edge label from the parent                  */
} ACNode;

typedef struct {
    ACNode *nodes;          /* nodes[0] is the root                        */
    uint32_t node_cap;
    int total_nodes;
    int pattern_count;
    bool built;             /* true once compiled (insert is then closed)  */
    /* compiled DFA (valid when built) */
    uint32_t *trans;        /* total_nodes rows of `stride` entries        */
    uint8_t  *has_out;      /* 1 if the node, or a dict ancestor, has output */
    uint16_t  classmap[ALPHABET_SIZE];
    uint32_t  stride;       /* number of byte classes                      */
} AhoCorasickAutomaton;

/* Heap bytes held by the automaton (nodes, DFA table and output records excluded). */
size_t ac_memory_bytes(const AhoCorasickAutomaton *ac);

AhoCorasickAutomaton *ac_init(void);

/*
 * Insert a pattern (byte-exact, case-sensitive). Severity must be 1..3.
 * Returns false on bad input, OOM, or if the automaton is already built.
 * Re-inserting an existing pattern keeps the higher severity.
 */
bool ac_insert_pattern(AhoCorasickAutomaton *ac, const char *pattern, int severity);

/*
 * BFS construction of failure links, dictionary links and the completed
 * goto function (every transition is defined, so search does exactly one
 * table lookup per input byte, with no failure-chain walking).
 * Must be called once after all patterns are inserted.
 */
void ac_build_failure_links(AhoCorasickAutomaton *ac);

/*
 * Scan `len` bytes of `text` in a single O(N + Z) pass. Reports the
 * highest-severity match found (first one on ties). `matched_pattern`
 * receives a NUL-terminated copy truncated to `pattern_cap` bytes (may be
 * NULL). Returns true if any pattern matched.
 */
bool ac_search_n(const AhoCorasickAutomaton *ac, const char *text, size_t len,
                 char *matched_pattern, size_t pattern_cap, int *matched_severity);

/* Convenience wrapper for NUL-terminated text. `matched_pattern` must hold
 * at least AC_MATCHED_PATTERN_MAX bytes (or be NULL). */
bool ac_search(AhoCorasickAutomaton *ac, const char *text,
               char *matched_pattern, int *matched_severity);

void ac_destroy(AhoCorasickAutomaton *ac);

#endif
