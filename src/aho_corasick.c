#include "aho_corasick.h"

#include <stdlib.h>
#include <string.h>

static char *dup_string(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

/* Appends a node; returns its index, or 0 on failure (0 is the root, never a new node). */
static uint32_t node_new(AhoCorasickAutomaton *ac, unsigned char ch)
{
    if ((uint32_t)ac->total_nodes >= ac->node_cap) {
        uint32_t ncap = ac->node_cap ? ac->node_cap * 2u : 256u;
        ACNode *nn;
        if (ncap < ac->node_cap || ncap > 0x7fffffffu / (uint32_t)sizeof(ACNode))
            return 0;
        nn = realloc(ac->nodes, (size_t)ncap * sizeof(*nn));
        if (!nn)
            return 0;
        ac->nodes = nn;
        ac->node_cap = ncap;
    }
    {
        uint32_t id = (uint32_t)ac->total_nodes++;
        memset(&ac->nodes[id], 0, sizeof(ac->nodes[id]));
        ac->nodes[id].ch = ch;
        return id;
    }
}

AhoCorasickAutomaton *ac_init(void)
{
    AhoCorasickAutomaton *ac = calloc(1, sizeof(*ac));
    if (!ac)
        return NULL;
    node_new(ac, 0);                         /* root = index 0 */
    if (ac->total_nodes != 1) {
        free(ac->nodes);
        free(ac);
        return NULL;
    }
    return ac;
}

static uint32_t find_child(const AhoCorasickAutomaton *ac, uint32_t parent, unsigned char ch)
{
    uint32_t c = ac->nodes[parent].first_child;
    while (c && ac->nodes[c].ch != ch)
        c = ac->nodes[c].next_sibling;
    return c;
}

bool ac_insert_pattern(AhoCorasickAutomaton *ac, const char *pattern, int severity)
{
    uint32_t cur = 0;
    OutputNode *o;

    if (!ac || !pattern || !*pattern || ac->built)
        return false;
    if (severity < 1 || severity > 3)
        return false;

    for (const unsigned char *p = (const unsigned char *)pattern; *p; p++) {
        uint32_t next = find_child(ac, cur, *p);
        if (!next) {
            next = node_new(ac, *p);
            if (!next)
                return false;                /* already-created prefix nodes are harmless */
            ac->nodes[next].next_sibling = ac->nodes[cur].first_child;   /* (array may have moved) */
            ac->nodes[cur].first_child = next;
        }
        cur = next;
    }

    for (o = ac->nodes[cur].output; o; o = o->next) {
        if (strcmp(o->pattern, pattern) == 0) {
            if (severity > o->severity)
                o->severity = severity;
            return true;
        }
    }

    o = malloc(sizeof(*o));
    if (!o)
        return false;
    o->pattern = dup_string(pattern);
    if (!o->pattern) {
        free(o);
        return false;
    }
    o->severity = severity;
    o->next = ac->nodes[cur].output;
    ac->nodes[cur].output = o;
    ac->pattern_count++;
    return true;
}

void ac_build_failure_links(AhoCorasickAutomaton *ac)
{
    uint32_t *queue = NULL, head = 0, tail = 0, n, c, i;
    bool used[ALPHABET_SIZE] = { false };
    uint32_t nclass = 1;                     /* class 0: bytes no pattern contains */
    bool any_unused = false;
    size_t cells;

    if (!ac || ac->built)
        return;
    n = (uint32_t)ac->total_nodes;

    for (i = 1; i < n; i++)
        used[ac->nodes[i].ch] = true;
    for (c = 0; c < ALPHABET_SIZE; c++)
        if (!used[c]) { any_unused = true; break; }
    if (!any_unused)
        nclass = 0;                          /* every byte is used: no spare class needed */
    for (c = 0; c < ALPHABET_SIZE; c++)
        ac->classmap[c] = used[c] ? (uint16_t)nclass++ : 0;
    ac->stride = nclass;

    cells = (size_t)n * ac->stride;
    if (n > 0x7fffffffu || cells / ac->stride != n)
        return;
    ac->trans = calloc(cells, sizeof(*ac->trans));      /* zero = "go to root" */
    ac->has_out = calloc(n, 1);
    queue = malloc(sizeof(*queue) * n);
    if (!ac->trans || !ac->has_out || !queue) {
        free(ac->trans); free(ac->has_out); free(queue);
        ac->trans = NULL; ac->has_out = NULL;
        return;                              /* stays unbuilt; ac_search reports no match */
    }

    /* Depth 1: fail to root; missing root edges already point at root (zero). */
    ac->nodes[0].fail = 0;
    ac->nodes[0].dict = 0;
    for (c = ac->nodes[0].first_child; c; c = ac->nodes[c].next_sibling) {
        ac->trans[ac->classmap[ac->nodes[c].ch]] = c;
        ac->nodes[c].fail = 0;
        ac->nodes[c].dict = 0;
        queue[tail++] = c;
    }

    /*
     * BFS in depth order. A node's fail target is strictly shallower, so its
     * row is already complete: start from a copy of it, then overwrite the
     * explicit children.
     */
    while (head < tail) {
        uint32_t u = queue[head++];
        uint32_t *urow = ac->trans + (size_t)u * ac->stride;
        const uint32_t *frow = ac->trans + (size_t)ac->nodes[u].fail * ac->stride;
        memcpy(urow, frow, (size_t)ac->stride * sizeof(*urow));
        for (c = ac->nodes[u].first_child; c; c = ac->nodes[c].next_sibling) {
            uint32_t cls = ac->classmap[ac->nodes[c].ch];
            uint32_t f = frow[cls];          /* DFA step of the failure state */
            urow[cls] = c;
            ac->nodes[c].fail = f;
            ac->nodes[c].dict = ac->nodes[f].output ? f : ac->nodes[f].dict;
            queue[tail++] = c;
        }
    }

    for (i = 0; i < n; i++)
        ac->has_out[i] = (uint8_t)(ac->nodes[i].output || ac->nodes[i].dict);

    free(queue);
    ac->built = true;
}

bool ac_search_n(const AhoCorasickAutomaton *ac, const char *text, size_t len,
                 char *matched_pattern, size_t pattern_cap, int *matched_severity)
{
    const OutputNode *best = NULL;
    uint32_t state = 0;
    size_t i;

    if (!ac || !ac->built || !text)
        return false;

    for (i = 0; i < len; i++) {
        state = ac->trans[(size_t)state * ac->stride + ac->classmap[(unsigned char)text[i]]];
        if (ac->has_out[state]) {
            uint32_t n = ac->nodes[state].output ? state : ac->nodes[state].dict;
            for (; n; n = ac->nodes[n].dict) {
                const OutputNode *o;
                for (o = ac->nodes[n].output; o; o = o->next) {
                    if (!best || o->severity > best->severity)
                        best = o;
                }
            }
            if (best && best->severity >= AC_SEVERITY_MAX)
                break;                       /* cannot be outranked */
        }
    }

    if (!best)
        return false;

    if (matched_pattern && pattern_cap > 0) {
        strncpy(matched_pattern, best->pattern, pattern_cap - 1);
        matched_pattern[pattern_cap - 1] = '\0';
    }
    if (matched_severity)
        *matched_severity = best->severity;
    return true;
}

bool ac_search(AhoCorasickAutomaton *ac, const char *text,
               char *matched_pattern, int *matched_severity)
{
    if (!text)
        return false;
    return ac_search_n(ac, text, strlen(text), matched_pattern,
                       matched_pattern ? AC_MATCHED_PATTERN_MAX : 0,
                       matched_severity);
}

size_t ac_memory_bytes(const AhoCorasickAutomaton *ac)
{
    size_t b;
    if (!ac)
        return 0;
    b = sizeof(*ac) + (size_t)ac->node_cap * sizeof(ACNode);
    if (ac->trans)
        b += (size_t)ac->total_nodes * ac->stride * sizeof(*ac->trans) + (size_t)ac->total_nodes;
    return b;
}

void ac_destroy(AhoCorasickAutomaton *ac)
{
    int i;
    if (!ac)
        return;
    for (i = 0; i < ac->total_nodes; i++) {
        OutputNode *o = ac->nodes[i].output;
        while (o) {
            OutputNode *on = o->next;
            free(o->pattern);
            free(o);
            o = on;
        }
    }
    free(ac->nodes);
    free(ac->trans);
    free(ac->has_out);
    free(ac);
}
