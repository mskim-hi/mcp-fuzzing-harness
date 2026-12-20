#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    // Calculate string length
    FriBidiStrIndex str_len = size / sizeof(FriBidiChar);
    if (str_len == 0 || str_len > 8000) return 0; // Limit for DoS prevention
    
    // Allocate input string and output array
    FriBidiChar *str = malloc(str_len * sizeof(FriBidiChar));
    FriBidiJoiningType *jtypes = malloc(str_len * sizeof(FriBidiJoiningType));
    
    if (!str || !jtypes) {
        free(str);
        free(jtypes);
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
    
    // Add characters with known joining types for meaningful testing
    if (str_len > 25) {
        // Arabic letters with different joining behaviors
        str[0] = 0x0627;  // ARABIC LETTER ALEF (R - right joining only)
        str[1] = 0x0628;  // ARABIC LETTER BEH (D - dual joining)
        str[2] = 0x062A;  // ARABIC LETTER TEH (D - dual joining)
        str[3] = 0x0629;  // ARABIC LETTER TEH MARBUTA (R - right joining only)
        str[4] = 0x062C;  // ARABIC LETTER JEEM (D - dual joining)
        str[5] = 0x062D;  // ARABIC LETTER HAH (D - dual joining)
        str[6] = 0x062E;  // ARABIC LETTER KHAH (D - dual joining)
        str[7] = 0x062F;  // ARABIC LETTER DAL (R - right joining only)
        str[8] = 0x0630;  // ARABIC LETTER THAL (R - right joining only)
        str[9] = 0x0631;  // ARABIC LETTER REH (R - right joining only)
        str[10] = 0x0632; // ARABIC LETTER ZAIN (R - right joining only)
        str[11] = 0x0633; // ARABIC LETTER SEEN (D - dual joining)
        str[12] = 0x0634; // ARABIC LETTER SHEEN (D - dual joining)
        str[13] = 0x0635; // ARABIC LETTER SAD (D - dual joining)
        str[14] = 0x0636; // ARABIC LETTER DAD (D - dual joining)
        str[15] = 0x0637; // ARABIC LETTER TAH (D - dual joining)
        str[16] = 0x0638; // ARABIC LETTER ZAH (D - dual joining)
        str[17] = 0x0639; // ARABIC LETTER AIN (D - dual joining)
        str[18] = 0x063A; // ARABIC LETTER GHAIN (D - dual joining)
        str[19] = 0x0641; // ARABIC LETTER FEH (D - dual joining)
        str[20] = 0x0642; // ARABIC LETTER QAF (D - dual joining)
        str[21] = 0x0643; // ARABIC LETTER KAF (D - dual joining)
        str[22] = 0x0644; // ARABIC LETTER LAM (D - dual joining)
        str[23] = 0x0645; // ARABIC LETTER MEEM (D - dual joining)
        str[24] = 0x0646; // ARABIC LETTER NOON (D - dual joining)
        
        // Non-Arabic characters
        str[25] = 0x0041; // LATIN LETTER A (U - non-joining)
        str[26] = 0x0020; // SPACE (U - non-joining)
        str[27] = 0x0300; // COMBINING GRAVE ACCENT (T - transparent)
        str[28] = 0x200D; // ZERO WIDTH JOINER (C - join causing)
        str[29] = 0x200C; // ZERO WIDTH NON-JOINER (U - non-joining)
    }
    
    // Test 1: Normal operation
    fribidi_get_joining_types(str, str_len, jtypes);
    
    // Test 2: Zero length
    fribidi_get_joining_types(str, 0, jtypes);
    
    // Test 3: Large length value (DoS test)
    FriBidiJoiningType *large_jtypes = malloc(str_len * sizeof(FriBidiJoiningType));
    if (large_jtypes) {
        fribidi_get_joining_types(str, (FriBidiStrIndex)-1, large_jtypes);
        free(large_jtypes);
    }
    
    // Test 4: NULL input string
    fribidi_get_joining_types(NULL, 0, jtypes);
    
    // Test 5: Small output buffer (buffer overflow test)
    FriBidiJoiningType small_jtypes[8];
    fribidi_get_joining_types(str, str_len, small_jtypes);
    
    // Test 6: Unicode edge cases
    FriBidiChar *unicode_edge = malloc(12 * sizeof(FriBidiChar));
    FriBidiJoiningType *types_edge = malloc(12 * sizeof(FriBidiJoiningType));
    if (unicode_edge && types_edge) {
        unicode_edge[0] = 0x0000;     // NULL character
        unicode_edge[1] = 0xFFFF;     // Max BMP
        unicode_edge[2] = 0x10000;    // First supplementary plane
        unicode_edge[3] = 0x10FFFF;   // Max Unicode
        unicode_edge[4] = 0xFFFE;     // Non-character
        unicode_edge[5] = 0xFDD0;     // Non-character
        unicode_edge[6] = 0xD800;     // High surrogate
        unicode_edge[7] = 0xDFFF;     // Low surrogate
        unicode_edge[8] = 0x110000;   // Beyond Unicode range
        unicode_edge[9] = 0xFFFFFFFF; // Max possible value
        unicode_edge[10] = 0x0600;    // ARABIC NUMBER SIGN
        unicode_edge[11] = 0x06FF;    // End of Arabic block
        
        fribidi_get_joining_types(unicode_edge, 12, types_edge);
        free(unicode_edge);
        free(types_edge);
    }
    
    // Test 7: Performance stress test with repetitive Arabic
    if (str_len > 100) {
        for (FriBidiStrIndex i = 0; i < str_len; i++) {
            str[i] = 0x0628 + (i % 40); // Arabic letters range
        }
        fribidi_get_joining_types(str, str_len, jtypes);
    }
    
    // Test 8: Mixed script heavy test
    if (str_len > 60) {
        for (FriBidiStrIndex i = 0; i < str_len / 3; i++) {
            str[i * 3] = 0x0628 + (i % 30);      // Arabic
            str[i * 3 + 1] = 0x0041 + (i % 26);  // Latin
            str[i * 3 + 2] = 0x0590 + (i % 32);  // Hebrew
        }
        fribidi_get_joining_types(str, str_len, jtypes);
    }
    
    // Test 9: Combining characters and control characters
    FriBidiChar *combining_chars = malloc(16 * sizeof(FriBidiChar));
    FriBidiJoiningType *types_combining = malloc(16 * sizeof(FriBidiJoiningType));
    if (combining_chars && types_combining) {
        combining_chars[0] = 0x0300;  // COMBINING GRAVE ACCENT
        combining_chars[1] = 0x0301;  // COMBINING ACUTE ACCENT
        combining_chars[2] = 0x0302;  // COMBINING CIRCUMFLEX ACCENT
        combining_chars[3] = 0x0303;  // COMBINING TILDE
        combining_chars[4] = 0x064B;  // ARABIC FATHATAN
        combining_chars[5] = 0x064C;  // ARABIC DAMMATAN
        combining_chars[6] = 0x064D;  // ARABIC KASRATAN
        combining_chars[7] = 0x064E;  // ARABIC FATHA
        combining_chars[8] = 0x200C;  // ZERO WIDTH NON-JOINER
        combining_chars[9] = 0x200D;  // ZERO WIDTH JOINER
        combining_chars[10] = 0x200E; // LEFT-TO-RIGHT MARK
        combining_chars[11] = 0x200F; // RIGHT-TO-LEFT MARK
        combining_chars[12] = 0x202A; // LEFT-TO-RIGHT EMBEDDING
        combining_chars[13] = 0x202B; // RIGHT-TO-LEFT EMBEDDING
        combining_chars[14] = 0x202C; // POP DIRECTIONAL FORMATTING
        combining_chars[15] = 0xFEFF; // ZERO WIDTH NO-BREAK SPACE
        
        fribidi_get_joining_types(combining_chars, 16, types_combining);
        free(combining_chars);
        free(types_combining);
    }
    
    // Test 10: Private use and unassigned areas
    FriBidiChar *private_unassigned = malloc(8 * sizeof(FriBidiChar));
    FriBidiJoiningType *types_private = malloc(8 * sizeof(FriBidiJoiningType));
    if (private_unassigned && types_private) {
        private_unassigned[0] = 0xE000;   // Private Use Area start
        private_unassigned[1] = 0xF8FF;   // Private Use Area end
        private_unassigned[2] = 0xF0000;  // Supplementary Private Use Area-A
        private_unassigned[3] = 0x100000; // Supplementary Private Use Area-B
        private_unassigned[4] = 0x0870;   // Unassigned in Arabic block
        private_unassigned[5] = 0x08FF;   // End of Arabic Extended-A
        private_unassigned[6] = 0xFB50;   // Arabic Presentation Forms-A start
        private_unassigned[7] = 0xFDFF;   // Arabic Presentation Forms-A end
        
        fribidi_get_joining_types(private_unassigned, 8, types_private);
        free(private_unassigned);
        free(types_private);
    }
    
    free(str);
    free(jtypes);
    return 0;
}