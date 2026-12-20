#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate string length
    FriBidiStrIndex str_len = size / sizeof(FriBidiChar);
    if (str_len == 0 || str_len > 5000) return 0;
    
    // Allocate input string and output arrays
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiBracketType *btypes = malloc(str_len * sizeof(FriBidiBracketType));
    FriBidiCharType *types = malloc(str_len * sizeof(FriBidiCharType));
    
    if (!str || !btypes || !types) {
        free(str);
        free(btypes);
        free(types);
        return 0;
    }
    
    // Fill string from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = i * sizeof(FriBidiChar);
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&str[i], data + offset, sizeof(FriBidiChar));
        } else {
            str[i] = data[i % size];
        }
    }
    
    // Add some known bracket characters
    if (str_len > 8) {
        str[0] = 0x0028; // (
        str[1] = 0x0029; // )
        str[2] = 0x005B; // [
        str[3] = 0x005D; // ]
        str[4] = 0x007B; // {
        str[5] = 0x007D; // }
        str[6] = 0x2329; // ⟨
        str[7] = 0x232A; // ⟩
    }
    
    // Get bidi character types first
    fribidi_get_bidi_types(str, str_len, types);
    
    // Test 1: Normal operation
    fribidi_get_bracket_types(str, str_len, types, btypes);
    
    // Test 2: Zero length
    fribidi_get_bracket_types(str, 0, types, btypes);
    
    // Test 3: Large length value
    fribidi_get_bracket_types(str, (FriBidiStrIndex)-1, types, btypes);
    
    // Test 4: Small output buffer
    FriBidiBracketType small_btypes[4];
    fribidi_get_bracket_types(str, str_len, types, small_btypes);
    
    // Test 5: NULL input string
    fribidi_get_bracket_types(NULL, 0, NULL, btypes);
    
    free(str);
    free(btypes);
    free(types);
    return 0;
}