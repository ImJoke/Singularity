#ifndef HIDING_FILES_DEF_H
#define HIDING_FILES_DEF_H

/* XOR-obfuscated pattern list — decoded at init by nch_decode_patterns().
 * NULL-terminated. */
extern const char *nch_patterns[];
void nch_decode_patterns(void);

#endif
