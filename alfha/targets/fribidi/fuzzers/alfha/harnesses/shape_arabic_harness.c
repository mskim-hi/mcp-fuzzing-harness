#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;
    
    // Extract flags from first bytes
    FriBidiFlags flags = (FriBidiFlags)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
    
    // Calculate string length
    FriBidiStrIndex str_len = (size - 4) / 3; // 1 for char, 1 for level, 1 for prop
    if (str_len == 0 || str_len > 3000) return 0;
    
    // Allocate arrays
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiLevel *embedding_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiArabicProp *ar_props = malloc(str_len * sizeof(FriBidiArabicProp));
    
    if (!str || !embedding_levels || !ar_props) {
        free(str);
        free(embedding_levels);
        free(ar_props);
        return 0;
    }
    
    // Fill arrays from fuzzer data
    for (FriBidiStrIndex i = 0; i < str_len; i++) {
        size_t offset = 4 + (i * 3);
        if (offset + 2 < size) {
            str[i] = (FriBidiChar)(data[offset] | (data[offset + 1] << 8));
            embedding_levels[i] = data[offset + 1] % 4; // Keep levels low
            ar_props[i] = data[offset + 2] % 16; // Arabic property range
        } else {
            str[i] = 0x0628; // Arabic Beh
            embedding_levels[i] = 0;
            ar_props[i] = 0;
        }
    }
    
    // Add Arabic characters for meaningful testing
    if (str_len > 10) {
        str[0] = 0x0628; // Arabic Beh
        str[1] = 0x0627; // Arabic Alef
        str[2] = 0x062A; // Arabic Teh
        str[3] = 0x0629; // Arabic Teh Marbuta
        str[4] = 0x062B; // Arabic Theh
        str[5] = 0x062C; // Arabic Jeem
        str[6] = 0x062D; // Arabic Hah
        str[7] = 0x062E; // Arabic Khah
        str[8] = 0x062F; // Arabic Dal
        str[9] = 0x0630; // Arabic Thal
    }
    
    // Test 1: Normal Arabic shaping
    fribidi_shape_arabic(
        flags,
        embedding_levels,
        str_len,
        ar_props,
        str
    );
    
    // Test 2: With default flags
    FriBidiChar *str_copy1 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy1) {
        memcpy(str_copy1, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_arabic(FRIBIDI_FLAGS_ARABIC, embedding_levels, str_len, ar_props, str_copy1);
        free(str_copy1);
    }
    
    // Test 3: Zero length
    fribidi_shape_arabic(flags, embedding_levels, 0, ar_props, str);
    
    // Test 4: Large length value
    FriBidiChar *str_copy2 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy2) {
        memcpy(str_copy2, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_arabic(flags, embedding_levels, (FriBidiStrIndex)-1, ar_props, str_copy2);
        free(str_copy2);
    }
    
    // Test 5: NULL Arabic properties
    FriBidiChar *str_copy3 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy3) {
        memcpy(str_copy3, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_arabic(flags, embedding_levels, str_len, NULL, str_copy3);
        free(str_copy3);
    }
    
    // Test 6: High embedding levels
    FriBidiLevel *high_levels = malloc(str_len * sizeof(FriBidiLevel));
    FriBidiChar *str_copy4 = malloc(str_len * sizeof(FriBidiChar));
    if (high_levels && str_copy4) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            high_levels[i] = 60 + (i % 3); // High levels
        }
        memcpy(str_copy4, str, str_len * sizeof(FriBidiChar));
        fribidi_shape_arabic(flags, high_levels, str_len, ar_props, str_copy4);
        free(high_levels);
        free(str_copy4);
    }
    
    free(str);
    free(embedding_levels);
    free(ar_props);
    return 0;
}