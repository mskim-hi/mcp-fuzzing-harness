#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;
    
    // Extract charset enum from first byte
    FriBidiCharSet char_set = (FriBidiCharSet)(data[0] % FRIBIDI_CHAR_SETS_NUM);
    
    // Remaining data as input string  
    const char *input_str = (const char*)(data + 1);
    FriBidiStrIndex input_len = size - 1;
    
    // Allocate output buffer - potential overflow target
    FriBidiChar *output = malloc(input_len * sizeof(FriBidiChar) + 1);
    if (!output) return 0;
    
    // Test 1: Normal conversion
    FriBidiStrIndex result_len = fribidi_charset_to_unicode(
        char_set, 
        input_str, 
        input_len, 
        output
    );
    
    // Test 2: Zero length input
    fribidi_charset_to_unicode(char_set, input_str, 0, output);
    
    // Test 3: NULL input string edge case
    fribidi_charset_to_unicode(char_set, NULL, 0, output);
    
    // Test 4: Large length value (potential integer overflow)
    if (input_len > 0) {
        FriBidiStrIndex large_len = (FriBidiStrIndex)-1;
        fribidi_charset_to_unicode(char_set, input_str, large_len, output);
    }
    
    // Test 5: Small output buffer (buffer overflow test)
    FriBidiChar small_output[4];
    fribidi_charset_to_unicode(char_set, input_str, input_len, small_output);
    
    free(output);
    return 0;
}