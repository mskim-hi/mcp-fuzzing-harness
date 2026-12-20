#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5) return 0;
    
    // Extract charset enum from first byte
    FriBidiCharSet char_set = (FriBidiCharSet)(data[0] % FRIBIDI_CHAR_SETS_NUM);
    
    // Convert remaining bytes to Unicode input
    FriBidiStrIndex unicode_len = (size - 1) / sizeof(FriBidiChar);
    if (unicode_len == 0) return 0;
    
    FriBidiChar *unicode_input = malloc(unicode_len * sizeof(FriBidiChar));
    if (!unicode_input) return 0;
    
    // Fill Unicode input from fuzzer data
    for (FriBidiStrIndex i = 0; i < unicode_len; i++) {
        size_t offset = 1 + (i * sizeof(FriBidiChar));
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&unicode_input[i], data + offset, sizeof(FriBidiChar));
        } else {
            unicode_input[i] = data[1 + (i % (size - 1))];
        }
    }
    
    // Allocate output buffer - potential overflow target
    char *output = malloc(unicode_len * 4 + 1); // UTF-8 can use up to 4 bytes per char
    if (!output) {
        free(unicode_input);
        return 0;
    }
    
    // Test 1: Normal conversion
    FriBidiStrIndex result_len = fribidi_unicode_to_charset(
        char_set,
        unicode_input,
        unicode_len,
        output
    );
    
    // Test 2: Zero length input
    fribidi_unicode_to_charset(char_set, unicode_input, 0, output);
    
    // Test 3: NULL input edge case
    fribidi_unicode_to_charset(char_set, NULL, 0, output);
    
    // Test 4: Large length value (potential integer overflow)
    FriBidiStrIndex large_len = (FriBidiStrIndex)-1;
    fribidi_unicode_to_charset(char_set, unicode_input, large_len, output);
    
    // Test 5: Small output buffer (buffer overflow test)
    char small_output[8];
    fribidi_unicode_to_charset(char_set, unicode_input, unicode_len, small_output);
    
    // Test 6: Invalid Unicode characters
    FriBidiChar invalid_unicode[] = {0xFFFE, 0xFFFF, 0xD800, 0xDFFF};
    fribidi_unicode_to_charset(char_set, invalid_unicode, 4, output);
    
    free(unicode_input);
    free(output);
    return 0;
}