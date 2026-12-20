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
        
        // Test 1: Get bracket type for character
        FriBidiBracketType bracket_type = fribidi_get_bracket(ch);
        
        // Verify result is valid - either no bracket or a valid bracket
        if (bracket_type != FRIBIDI_NO_BRACKET) {
            // If it's a bracket, test the bracket functions
            FRIBIDI_IS_BRACKET_OPEN(bracket_type);
            FRIBIDI_BRACKET_ID(bracket_type);
        }
    }
    
    // Test 2: Test known bracket characters
    FriBidiChar known_opening_brackets[] = {
        0x0028, // (
        0x005B, // [
        0x007B, // {
        0x2329, // 〈 Left-Pointing Angle Bracket
    };
    
    FriBidiChar known_closing_brackets[] = {
        0x0029, // )
        0x005D, // ]
        0x007D, // }
        0x232A, // 〉 Right-Pointing Angle Bracket
    };
    
    // Test opening brackets
    for (size_t i = 0; i < sizeof(known_opening_brackets) / sizeof(known_opening_brackets[0]); i++) {
        FriBidiBracketType result = fribidi_get_bracket(known_opening_brackets[i]);
        
        // Check if it's recognized as a bracket and if it's an opening bracket
        if (result != FRIBIDI_NO_BRACKET) {
            if (!FRIBIDI_IS_BRACKET_OPEN(result)) {
                // Expected opening bracket but got closing bracket
            }
        }
    }
    
    // Test closing brackets  
    for (size_t i = 0; i < sizeof(known_closing_brackets) / sizeof(known_closing_brackets[0]); i++) {
        FriBidiBracketType result = fribidi_get_bracket(known_closing_brackets[i]);
        
        // Check if it's recognized as a bracket and if it's a closing bracket
        if (result != FRIBIDI_NO_BRACKET) {
            if (FRIBIDI_IS_BRACKET_OPEN(result)) {
                // Expected closing bracket but got opening bracket
            }
        }
    }
    
    // Test 3: Test non-bracket characters (should return FRIBIDI_NO_BRACKET)
    FriBidiChar non_brackets[] = {
        0x0041, // Latin A
        0x0061, // Latin a
        0x05D0, // Hebrew Alef
        0x0628, // Arabic Beh
        0x4E00, // CJK Unified Ideograph
        0x3042, // Hiragana A
        0x0020, // Space
        0x000A, // Line feed
        0x002D, // Hyphen-minus
        0x002E, // Full stop
        0x0030, // Digit zero
        0x0031, // Digit one
        0x002B, // Plus sign
        0x002A, // Asterisk
        0x0021, // Exclamation mark
        0x003F, // Question mark
        0x0040, // At sign
        0x0023, // Number sign
        0x0024, // Dollar sign
        0x0025, // Percent sign
        0x005E, // Circumflex accent
        0x0026, // Ampersand
        0x007C, // Vertical line
        0x005C, // Reverse solidus
        0x002F, // Solidus
        0x003D, // Equals sign
        0x002C, // Comma
        0x003B, // Semicolon
        0x003A, // Colon
        0x0022, // Quotation mark
        0x0027  // Apostrophe
    };
    
    size_t non_bracket_count = sizeof(non_brackets) / sizeof(non_brackets[0]);
    for (size_t i = 0; i < non_bracket_count; i++) {
        FriBidiBracketType result = fribidi_get_bracket(non_brackets[i]);
        
        // Should return NO_BRACKET
        if (result != FRIBIDI_NO_BRACKET) {
            // Unexpected bracket classification - potential logic error
        }
    }
    
    // Test 4: Test edge case Unicode values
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
        FriBidiBracketType result = fribidi_get_bracket(edge_cases[i]);
        
        // Most should return NO_BRACKET, but some might be valid brackets
        if (result != FRIBIDI_NO_BRACKET) {
            // If it's a bracket, test the bracket functions
            FRIBIDI_IS_BRACKET_OPEN(result);
            FRIBIDI_BRACKET_ID(result);
        }
    }
    
    // Test 5: Test quotation marks (special bracket cases)
    FriBidiChar quotation_marks[] = {
        0x0022, // Quotation mark
        0x0027, // Apostrophe
        0x00AB, // Left-pointing double angle quotation mark «
        0x00BB, // Right-pointing double angle quotation mark »
        0x2018, // Left single quotation mark '
        0x2019, // Right single quotation mark '
        0x201A, // Single low-9 quotation mark ‚
        0x201B, // Single high-reversed-9 quotation mark ‛
        0x201C, // Left double quotation mark "
        0x201D, // Right double quotation mark "
        0x201E, // Double low-9 quotation mark „
        0x201F, // Double high-reversed-9 quotation mark ‟
        0x2039, // Single left-pointing angle quotation mark ‹
        0x203A, // Single right-pointing angle quotation mark ›
        0x300C, // Left corner bracket 「
        0x300D, // Right corner bracket 」
        0x300E, // Left white corner bracket 『
        0x300F, // Right white corner bracket 』
        0x301D, // Reversed double prime quotation mark 〝
        0x301E, // Double prime quotation mark 〞
        0x301F, // Low double prime quotation mark 〟
        0xFF02, // Fullwidth quotation mark ＂
        0xFF07, // Fullwidth apostrophe ＇
        0xFF62, // Halfwidth left corner bracket ｢
        0xFF63  // Halfwidth right corner bracket ｣
    };
    
    size_t quote_count = sizeof(quotation_marks) / sizeof(quotation_marks[0]);
    for (size_t i = 0; i < quote_count; i++) {
        FriBidiBracketType result = fribidi_get_bracket(quotation_marks[i]);
        // Results may vary - some quotation marks are treated as brackets
    }
    
    // Test 6: Performance stress test
    for (int round = 0; round < 10; round++) {
        for (size_t i = 0; i < char_count && i < 100; i++) {
            FriBidiChar test_char = data[i] | (data[(i + 1) % size] << 8);
            fribidi_get_bracket(test_char);
        }
    }
    
    // Test 7: Test mathematical brackets
    FriBidiChar math_brackets[] = {
        0x27E6, 0x27E7, // ⟦ ⟧ Mathematical white square brackets
        0x27E8, 0x27E9, // ⟨ ⟩ Mathematical angle brackets
        0x27EA, 0x27EB, // ⟪ ⟫ Mathematical double angle brackets
        0x27EC, 0x27ED, // ⟬ ⟭ Mathematical white tortoise shell brackets
        0x27EE, 0x27EF, // ⟮ ⟯ Mathematical flattened parentheses
        0x2308, 0x2309, // ⌈ ⌉ Left/right ceiling
        0x230A, 0x230B, // ⌊ ⌋ Left/right floor
        0x2329, 0x232A  // 〈 〉 Left/right-pointing angle brackets
    };
    
    size_t math_count = sizeof(math_brackets) / sizeof(math_brackets[0]);
    for (size_t i = 0; i < math_count; i++) {
        FriBidiBracketType result = fribidi_get_bracket(math_brackets[i]);
        // Should return appropriate bracket type
    }
    
    return 0;
}