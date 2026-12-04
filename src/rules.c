#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "rules.h"

#include "common.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_MAX_LEN 1024

static bool is_blank(char c) { return c == ' ' || c == '\t'; }

int rules_parse_line(const char *line, int *severity, char *pattern, size_t cap)
{
    const char *p = line, *end;
    size_t n;
    int sev;

    while (is_blank(*p)) p++;
    if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r')
        return 0;

    switch (*p) {
    case '1': case 'W': case 'w': sev = SEVERITY_WARNING;    break;
    case '2': case 'S': case 's': sev = SEVERITY_SUSPICIOUS; break;
    case '3': case 'C': case 'c': sev = SEVERITY_CRITICAL;   break;
    default: return -1;
    }
    p++;
    if (!is_blank(*p))
        return -1;                       /* severity must be a lone token */
    while (is_blank(*p)) p++;

    end = p + strlen(p);
    while (end > p && (end[-1] == '\n' || end[-1] == '\r'))
        end--;

    if (*p == '"') {                     /* quoted: keep inner blanks verbatim */
        const char *q = end;
        while (q > p + 1 && is_blank(q[-1])) q--;
        if (q - p < 2 || q[-1] != '"')
            return -1;
        p++;
        end = q - 1;
    } else {
        while (end > p && is_blank(end[-1])) end--;
    }

    n = (size_t)(end - p);
    if (n == 0 || n >= cap)
        return -1;
    memcpy(pattern, p, n);
    pattern[n] = '\0';
    *severity = sev;
    return 1;
}

bool rules_load_file(AhoCorasickAutomaton *ac, const char *path, RulesStats *stats)
{
    FILE *f;
    char line[LINE_MAX_LEN], pat[AC_MATCHED_PATTERN_MAX];
    unsigned lineno = 0;

    if (!ac || !path)
        return false;
    f = fopen(path, "r");
    if (!f)
        return false;

    while (fgets(line, sizeof(line), f)) {
        int sev = 0, r;
        lineno++;
        if (strchr(line, '\n') == NULL && !feof(f)) {      /* over-long line: skip the rest of it */
            int ch;
            while ((ch = fgetc(f)) != EOF && ch != '\n') { }
            fprintf(stderr, "rules: %s:%u: line too long, skipped\n", path, lineno);
            if (stats) stats->rejected++;
            continue;
        }
        r = rules_parse_line(line, &sev, pat, sizeof(pat));
        if (r < 0) {
            fprintf(stderr, "rules: %s:%u: malformed rule, skipped\n", path, lineno);
            if (stats) stats->rejected++;
        } else if (r > 0) {
            if (!ac_insert_pattern(ac, pat, sev)) {
                fclose(f);
                return false;                              /* OOM */
            }
        }
    }
    fclose(f);
    if (stats) stats->files++;
    return true;
}

static int cmp_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

bool rules_load_dir(AhoCorasickAutomaton *ac, const char *dir, RulesStats *stats)
{
    DIR *d;
    struct dirent *de;
    char **names = NULL;
    size_t n = 0, cap = 0, i;
    bool ok = true;

    if (!ac || !dir || !(d = opendir(dir)))
        return false;

    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l > 4 && strcmp(de->d_name + l - 4, ".txt") == 0) {
            if (n == cap) {
                char **t = realloc(names, (cap ? cap * 2 : 8) * sizeof(*names));
                if (!t) { ok = false; break; }
                names = t;
                cap = cap ? cap * 2 : 8;
            }
            names[n] = malloc(l + 1);
            if (!names[n]) { ok = false; break; }
            memcpy(names[n++], de->d_name, l + 1);
        }
    }
    closedir(d);

    if (ok && n > 1)
        qsort(names, n, sizeof(*names), cmp_names);
    for (i = 0; ok && i < n; i++) {
        char path[1024];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        ok = rules_load_file(ac, path, stats);
    }
    for (i = 0; i < n; i++)
        free(names[i]);
    free(names);

    if (ok && stats)
        stats->patterns = (size_t)ac->pattern_count;
    return ok && n > 0;
}
