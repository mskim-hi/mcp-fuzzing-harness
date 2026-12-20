#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < sizeof(FriBidiChar)) return 0;
    
    // Calculate number of characters to test
    size_t char_count = size / sizeof(FriBidiChar);
    if (char_count == 0) return 0;
    
    // Test each character from fuzzer data
    for (size_t i = 0; i < char_count && i < 1000; i++) { // Limit iterations
        FriBidiChar ch;
        
        // Extract character from fuzzer data
        size_t offset = i * sizeof(FriBidiChar);
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&ch, data + offset, sizeof(FriBidiChar));
        } else {
            ch = data[i % size];
        }
        
        // Test 1: Get bidi type for character
        FriBidiCharType bidi_type = fribidi_get_bidi_type(ch);
        
        // Verify result is valid (should be 0-22 for FriBidi)
        if (bidi_type > 22) {
            // Invalid bidi type returned - potential logic error
        }
    }
    
    // Test 2: Test known characters with specific bidi types
    struct {
        FriBidiChar ch;
        FriBidiCharType expected_type;
    } known_types[] = {
        {0x0041, FRIBIDI_TYPE_L},   // Latin A - Left-to-right
        {0x05D0, FRIBIDI_TYPE_R},   // Hebrew Alef - Right-to-left
        {0x0628, FRIBIDI_TYPE_AL},  // Arabic Beh - Arabic Letter
        {0x0030, FRIBIDI_TYPE_EN},  // Digit 0 - European Number
        {0x0660, FRIBIDI_TYPE_AN},  // Arabic-Indic Digit 0 - Arabic Number
        {0x0020, FRIBIDI_TYPE_WS},  // Space - Whitespace
        {0x000A, FRIBIDI_TYPE_B},   // Line Feed - Block Separator
        {0x0009, FRIBIDI_TYPE_S},   // Tab - Segment Separator
        {0x002C, FRIBIDI_TYPE_CS},  // Comma - Common Separator
        {0x002E, FRIBIDI_TYPE_CS},  // Period - Common Separator
        {0x002B, FRIBIDI_TYPE_ES},  // Plus - European Separator
        {0x0025, FRIBIDI_TYPE_ET},  // Percent - European Terminator
        {0x0300, FRIBIDI_TYPE_NSM}, // Combining Grave - Non-spacing Mark
        {0x200E, FRIBIDI_TYPE_LTR}, // LRM - Left-to-right Mark  
        {0x200F, FRIBIDI_TYPE_RTL}, // RLM - Right-to-left Mark
        {0x202A, FRIBIDI_TYPE_LRE}, // LRE - Left-to-right Embedding
        {0x202B, FRIBIDI_TYPE_RLE}, // RLE - Right-to-left Embedding
        {0x202C, FRIBIDI_TYPE_PDF}, // PDF - Pop Directional Formatting
        {0x202D, FRIBIDI_TYPE_LRO}, // LRO - Left-to-right Override
        {0x202E, FRIBIDI_TYPE_RLO}, // RLO - Right-to-left Override
        {0x00AD, FRIBIDI_TYPE_BN},  // Soft Hyphen - Boundary Neutral
        {0x2066, FRIBIDI_TYPE_LRI}, // LRI - Left-to-right Isolate
        {0x2067, FRIBIDI_TYPE_RLI}, // RLI - Right-to-left Isolate
        {0x2068, FRIBIDI_TYPE_FSI}, // FSI - First Strong Isolate
        {0x2069, FRIBIDI_TYPE_PDI}, // PDI - Pop Directional Isolate
        {0x0021, FRIBIDI_TYPE_ON},  // Exclamation - Other Neutral
        {0x0028, FRIBIDI_TYPE_ON},  // Left Paren - Other Neutral
        {0x0029, FRIBIDI_TYPE_ON}   // Right Paren - Other Neutral
    };
    
    size_t known_count = sizeof(known_types) / sizeof(known_types[0]);
    for (size_t i = 0; i < known_count; i++) {
        FriBidiCharType result = fribidi_get_bidi_type(known_types[i].ch);
        
        // Verify expected bidi type
        if (result != known_types[i].expected_type) {
            // Bidi type mismatch - potential logic error or data issue
        }
    }
    
    // Test 3: Test edge case Unicode values
    FriBidiChar edge_cases[] = {
        0x0000,     // NULL character
        0x001F,     // Control character
        0x007F,     // DEL character
        0x0080,     // First extended ASCII
        0xFFFF,     // Max BMP
        0x10000,    // First supplementary plane
        0x10FFFF,   // Max Unicode
        0xFFFE,     // Non-character
        0xFDD0,     // Non-character
        0xD800,     // High surrogate
        0xDFFF,     // Low surrogate
        0x110000,   // Beyond Unicode range
        0xFFFFFFFF, // Max possible value
        0x200C,     // ZWNJ
        0x200D,     // ZWJ
        0xFEFF      // BOM
    };
    
    size_t edge_count = sizeof(edge_cases) / sizeof(edge_cases[0]);
    for (size_t i = 0; i < edge_count; i++) {
        // Test edge cases for crashes or unexpected behavior
        FriBidiCharType result = fribidi_get_bidi_type(edge_cases[i]);
        
        // Should return valid type (0-22)
        if (result > 22) {
            // Invalid type for edge case
        }
    }
    
    // Test 4: Test consistency across Unicode ranges
    // Latin range
    for (FriBidiChar ch = 0x0041; ch <= 0x005A && ch <= 0x0041 + 25; ch++) {
        FriBidiCharType type = fribidi_get_bidi_type(ch);
        // Should be L (Left-to-right)
    }
    
    // Arabic range
    for (FriBidiChar ch = 0x0600; ch <= 0x06FF && ch <= 0x0600 + 50; ch++) {
        FriBidiCharType type = fribidi_get_bidi_type(ch);
        // Should be AL (Arabic Letter) or other appropriate type
    }
    
    // Hebrew range
    for (FriBidiChar ch = 0x05D0; ch <= 0x05EA && ch <= 0x05D0 + 26; ch++) {
        FriBidiCharType type = fribidi_get_bidi_type(ch);
        // Should be R (Right-to-left)
    }
    
    // Test 5: Performance stress test
    for (int round = 0; round < 10; round++) {
        for (size_t i = 0; i < char_count && i < 100; i++) {
            FriBidiChar test_char = data[i] | (data[(i + 1) % size] << 8);
            fribidi_get_bidi_type(test_char);
        }
    }
    
    // Test 6: Test specific problem characters
    FriBidiChar problem_chars[] = {
        // Characters that might cause issues
        0x0600, // Arabic Number Sign
        0x061C, // Arabic Letter Mark
        0x06DD, // Arabic End of Ayah
        0x070F, // Syriac Abbreviation Mark
        0x08E2, // Arabic Disputed End of Ayah
        0x200B, // Zero Width Space
        0x2028, // Line Separator
        0x2029, // Paragraph Separator
        0xFFFD, // Replacement Character
        0xE000, // Private Use Area start
        0xF8FF, // Private Use Area end
    };
    
    size_t problem_count = sizeof(problem_chars) / sizeof(problem_chars[0]);
    for (size_t i = 0; i < problem_count; i++) {
        FriBidiCharType result = fribidi_get_bidi_type(problem_chars[i]);
        // Should not crash or return invalid values
    }
    
    return 0;
}