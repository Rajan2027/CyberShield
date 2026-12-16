/* rev2 - "Crackme" (hard)
 * Enter the right password to unlock the flag. The check is not a plain string
 * compare - each character of your input is transformed and compared against
 * `expected[]`. Read the transform out of the disassembly; it's linear and
 * invertible, no brute force needed.
 */
#include <stdio.h>
#include <string.h>

static const unsigned char expected[] = {0x75, 0x75, 0x7a, 0x04, 0x7f, 0x0e, 0x17, 0x16, 0x69, 0x72, 0x79, 0x04};
static const unsigned int expected_len = 12;

static const unsigned char flag_enc[] = {0x19, 0x0e, 0x1c, 0x09, 0x1f, 0x0e, 0x21, 0x2a, 0x3b, 0x2e, 0x33, 0x3f, 0x34, 0x39, 0x3f, 0x05, 0x2a, 0x36, 0x2f, 0x29, 0x05, 0x3e, 0x33, 0x29, 0x3b, 0x29, 0x29, 0x3f, 0x37, 0x38, 0x36, 0x23, 0x05, 0x2d, 0x33, 0x34, 0x29, 0x27};
static const unsigned int flag_len = 38;
static const unsigned char flag_key = 0x5a;

int main(void) {
    char buf[64];
    if (!fgets(buf, sizeof(buf), stdin)) {
        return 1;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = 0;
    }
    if (len != expected_len) {
        printf("Nope.\n");
        return 1;
    }
    for (unsigned int i = 0; i < expected_len; i++) {
        unsigned char transformed = (unsigned char)(((int)(unsigned char)buf[i] + (int)i * 7) % 128);
        if (transformed != expected[i]) {
            printf("Nope.\n");
            return 1;
        }
    }
    printf("Flag: ");
    for (unsigned int i = 0; i < flag_len; i++) {
        putchar(flag_enc[i] ^ flag_key);
    }
    printf("\n");
    return 0;
}
