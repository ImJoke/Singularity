#ifndef HIDING_FILES_DEF_H
#define HIDING_FILES_DEF_H

/* XOR-obfuscated pattern list — decoded at init by nch_decode_patterns().
 * Defined in modules/hidden_patterns.c.  NULL-terminated. */
extern const char *hidden_patterns[];
void nch_decode_patterns(void);

#endif
