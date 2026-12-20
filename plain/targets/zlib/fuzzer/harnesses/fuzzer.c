#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "zlib.h"

#define MAX_SIZE (1024 * 1024)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > MAX_SIZE) {
        return 0;
    }

    uLong destLen = compressBound(size);
    if (destLen == 0) {
        return 0;
    }

    Bytef *dest = malloc(destLen);
    if (!dest) {
        return 0;
    }

    uLong origDestLen = destLen;
    int ret = compress(dest, &destLen, (const Bytef *)data, size);
    
    if (ret == Z_OK && destLen > 0) {
        uLongf uncompLen = size * 2;
        Bytef *uncomp = malloc(uncompLen);
        if (uncomp) {
            uncompress(uncomp, &uncompLen, dest, destLen);
            free(uncomp);
        }
    }

    free(dest);
    return 0;
}