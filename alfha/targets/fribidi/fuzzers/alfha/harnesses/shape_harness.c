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
            embedding_levels[i] = data[offset + 1] % 4;
            ar_props[i] = data[offset + 2] % 16;
        } else {
            str[i] = 0x0041; // Latin A
            embedding_levels[i] = 0;
            ar_props[i] = 0;
        }
    }
    
    // Add mix of characters for comprehensive testing
    if (str_len > 12) {
        str[0] = 0x0041; // Latin A
        str[1] = 0x0628; // Arabic Beh
        str[2] = 0x0028; // Left parenthesis (mirroring test)
        str[3] = 0x0029; // Right parenthesis
        str[4] = 0x005B; // Left square bracket
        str[5] = 0x005D; // Right square bracket
        str[6] = 0x062D; // Arabic Hah
        str[7] = 0x0632; // Arabic Zain
        str[8] = 0x0633; // Arabic Seen
        str[9] = 0x0634; // Arabic Sheen
        str[10] = 0x0635; // Arabic Sad
        str[11] = 0x0636; // Arabic Dad
        
        embedding_levels[2] = 1; // RTL context for mirroring
        embedding_levels[4] = 1;
    }
    
    // Test 1: Normal shaping with all features
    fribidi_shape(
        flags,
        embedding_levels,
        str_len,
        ar_props,
        str
    );
    
    // Test 2: Only mirroring (no Arabic properties)
    FriBidiChar *str_copy1 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy1) {
        memcpy(str_copy1, str, str_len * sizeof(FriBidiChar));
        fribidi_shape(FRIBIDI_FLAG_SHAPE_MIRRORING, embedding_levels, str_len, NULL, str_copy1);
        free(str_copy1);
    }
    
    // Test 3: Arabic shaping without mirroring
    FriBidiChar *str_copy2 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy2) {
        memcpy(str_copy2, str, str_len * sizeof(FriBidiChar));
        fribidi_shape(FRIBIDI_FLAGS_ARABIC & ~FRIBIDI_FLAG_SHAPE_MIRRORING, embedding_levels, str_len, ar_props, str_copy2);
        free(str_copy2);
    }
    
    // Test 4: Zero length
    fribidi_shape(flags, embedding_levels, 0, ar_props, str);
    
    // Test 5: Large length value
    FriBidiChar *str_copy3 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy3) {
        memcpy(str_copy3, str, str_len * sizeof(FriBidiChar));
        fribidi_shape(flags, embedding_levels, (FriBidiStrIndex)-1, ar_props, str_copy3);
        free(str_copy3);
    }
    
    // Test 6: NULL Arabic properties (should skip Arabic shaping)
    FriBidiChar *str_copy4 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy4) {
        memcpy(str_copy4, str, str_len * sizeof(FriBidiChar));
        fribidi_shape(flags, embedding_levels, str_len, NULL, str_copy4);
        free(str_copy4);
    }
    
    // Test 7: All shaping flags enabled
    FriBidiChar *str_copy5 = malloc(str_len * sizeof(FriBidiChar));
    if (str_copy5) {
        memcpy(str_copy5, str, str_len * sizeof(FriBidiChar));
        FriBidiFlags all_flags = FRIBIDI_FLAG_SHAPE_MIRRORING | 
                                FRIBIDI_FLAG_SHAPE_ARAB_PRES |
                                FRIBIDI_FLAG_SHAPE_ARAB_LIGA |
                                FRIBIDI_FLAG_SHAPE_ARAB_CONSOLE;
        fribidi_shape(all_flags, embedding_levels, str_len, ar_props, str_copy5);
        free(str_copy5);
    }
    
    free(str);
    free(embedding_levels);
    free(ar_props);
    return 0;
}