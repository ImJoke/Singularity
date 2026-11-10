#ifndef NCH_STR_H
#define NCH_STR_H

#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/types.h>

/* Case-insensitive substring test. Used by the getdents and stat filters so
 * "Singularity"/"SINGULARITY" match the same pattern. Single definition: it
 * used to be duplicated verbatim in hiding_directory.c and hiding_stat.c. */
static __always_inline bool ci_contains(const char *haystack, const char *needle)
{
    const char *p;
    size_t nl;

    if (!haystack || !needle)
        return false;
    nl = strlen(needle);
    if (nl == 0)
        return true;
    for (p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

#endif
