#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate string length
    FriBidiStrIndex str_len = size / sizeof(FriBidiChar);
    if (str_len == 0 || str_len > 10000) return 0; // Limit for DoS prevention
    
    // Allocate input string and output array
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiCharType *btypes = malloc(str_len * sizeof(FriBidiCharType));
    
    if (!str || !btypes) {
        free(str);
        free(btypes);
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
    
    // Add known characters with different bidi types for testing
    if (str_len > 20) {
        str[0] = 0x0041;  // LATIN CAPITAL LETTER A (L)
        str[1] = 0x05D0;  // HEBREW LETTER ALEF (R)
        str[2] = 0x0628;  // ARABIC LETTER BEH (AL)
        str[3] = 0x0030;  // DIGIT ZERO (EN)
        str[4] = 0x0660;  // ARABIC-INDIC DIGIT ZERO (AN)
        str[5] = 0x002C;  // COMMA (CS)
        str[6] = 0x002E;  // FULL STOP (CS)
        str[7] = 0x0020;  // SPACE (WS)
        str[8] = 0x000A;  // LINE FEED (B)
        str[9] = 0x000D;  // CARRIAGE RETURN (B)
        str[10] = 0x0009; // CHARACTER TABULATION (S)
        str[11] = 0x200E; // LEFT-TO-RIGHT MARK (LRM)
        str[12] = 0x200F; // RIGHT-TO-LEFT MARK (RLM)
        str[13] = 0x202A; // LEFT-TO-RIGHT EMBEDDING (LRE)
        str[14] = 0x202B; // RIGHT-TO-LEFT EMBEDDING (RLE)
        str[15] = 0x202C; // POP DIRECTIONAL FORMATTING (PDF)
        str[16] = 0x202D; // LEFT-TO-RIGHT OVERRIDE (LRO)
        str[17] = 0x202E; // RIGHT-TO-LEFT OVERRIDE (RLO)
        str[18] = 0x0300; // COMBINING GRAVE ACCENT (NSM)
        str[19] = 0x00AD; // SOFT HYPHEN (BN)
    }
    
    // Test 1: Normal operation
    fribidi_get_bidi_types(str, str_len, btypes);
    
    // Test 2: Zero length
    fribidi_get_bidi_types(str, 0, btypes);
    
    // Test 3: Large length value (DoS test)
    FriBidiCharType *large_btypes = malloc(str_len * sizeof(FriBidiCharType));
    if (large_btypes) {
        fribidi_get_bidi_types(str, (FriBidiStrIndex)-1, large_btypes);
        free(large_btypes);
    }
    
    // Test 4: NULL input string
    fribidi_get_bidi_types(NULL, 0, btypes);
    
    // Test 5: Small output buffer (buffer overflow test)
    FriBidiCharType small_btypes[8];
    fribidi_get_bidi_types(str, str_len, small_btypes);
    
    // Test 6: Maximum Unicode values
    FriBidiChar *unicode_max = malloc(10 * sizeof(FriBidiChar));
    FriBidiCharType *types_max = malloc(10 * sizeof(FriBidiCharType));
    if (unicode_max && types_max) {
        unicode_max[0] = 0x0000;     // NULL
        unicode_max[1] = 0xFFFF;     // Max BMP
        unicode_max[2] = 0x10000;    // First supplementary plane
        unicode_max[3] = 0x10FFFF;   // Max Unicode
        unicode_max[4] = 0xFFFE;     // Non-character
        unicode_max[5] = 0xFDD0;     // Non-character
        unicode_max[6] = 0xD800;     // High surrogate
        unicode_max[7] = 0xDFFF;     // Low surrogate
        unicode_max[8] = 0x110000;   // Beyond Unicode range
        unicode_max[9] = 0xFFFFFFFF; // Max possible value
        
        fribidi_get_bidi_types(unicode_max, 10, types_max);
        free(unicode_max);
        free(types_max);
    }
    
    // Test 7: Performance stress test with repetitive characters
    if (str_len > 100) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            str[i] = 0x0628; // Arabic Beh - complex bidi type
        }
        fribidi_get_bidi_types(str, str_len, btypes);
    }
    
    // Test 8: Mixed direction heavy test
    if (str_len > 50) {
        for (FriBidiStrIndex i = 0; i < str_len / 2; i++) {
            str[i * 2] = 0x0041 + (i % 26);     // Latin
            str[i * 2 + 1] = 0x05D0 + (i % 22); // Hebrew
        }
        fribidi_get_bidi_types(str, str_len, btypes);
    }
    
    // Test 9: Private use area characters
    FriBidiChar *private_use = malloc(8 * sizeof(FriBidiChar));
    FriBidiCharType *types_private = malloc(8 * sizeof(FriBidiCharType));
    if (private_use && types_private) {
        private_use[0] = 0xE000; // Private Use Area start
        private_use[1] = 0xF8FF; // Private Use Area end
        private_use[2] = 0xF0000; // Supplementary Private Use Area-A start
        private_use[3] = 0xFFFFD; // Supplementary Private Use Area-A end
        private_use[4] = 0x100000; // Supplementary Private Use Area-B start
        private_use[5] = 0x10FFFD; // Supplementary Private Use Area-B end
        private_use[6] = 0xFFFE;   // Non-character
        private_use[7] = 0xFFFF;   // Non-character
        
        fribidi_get_bidi_types(private_use, 8, types_private);
        free(private_use);
        free(types_private);
    }
    
    free(str);
    free(btypes);
    return 0;
}