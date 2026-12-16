/* rev1 - "Strings and XOR" (medium)
 * This program never prints the flag under any input - it's hidden as XOR'd
 * bytes in .rodata. Pull the bytes out statically and brute-force the single
 * byte key (hint: it's one byte, so there are only 256 possibilities, and only
 * one of them produces a readable "CTFSET{...}" string).
 */
#include <stdio.h>

static const unsigned char secret[] = {0x19, 0x0e, 0x1c, 0x09, 0x1f, 0x0e, 0x21, 0x28, 0x3f, 0x2c, 0x3f, 0x28, 0x29, 0x33, 0x34, 0x3d, 0x05, 0x33, 0x29, 0x05, 0x30, 0x2f, 0x29, 0x2e, 0x05, 0x2a, 0x3b, 0x2e, 0x33, 0x3f, 0x34, 0x2e, 0x05, 0x28, 0x3f, 0x3b, 0x3e, 0x33, 0x34, 0x3d, 0x27};
static const unsigned int secret_len = 41;

int main(void) {
    /* Referencing secret_len keeps the compiler from discarding `secret`. */
    if (secret_len == 0) {
        return 1;
    }
    printf("Access denied.\n");
    return 0;
}
