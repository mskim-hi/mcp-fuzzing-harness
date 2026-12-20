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
        FriBidiChar mirrored_ch;
        
        // Extract character from fuzzer data
        size_t offset = i * sizeof(FriBidiChar);
        if (offset + sizeof(FriBidiChar) <= size) {
            memcpy(&ch, data + offset, sizeof(FriBidiChar));
        } else {
            ch = data[i % size];
        }
        
        // Test 1: Normal mirroring operation
        fribidi_boolean has_mirror = fribidi_get_mirror_char(ch, &mirrored_ch);
        
        // Test 2: NULL output pointer (potential crash)
        fribidi_get_mirror_char(ch, NULL);
        
        // Test 3: Test if mirrored character also has a mirror (should be original)
        if (has_mirror) {
            FriBidiChar double_mirrored;
            fribidi_boolean double_has_mirror = fribidi_get_mirror_char(mirrored_ch, &double_mirrored);
            
            // Logic check: if A mirrors to B, then B should mirror to A
            if (double_has_mirror && double_mirrored != ch) {
                // Potential logic error in mirror table
            }
        }
    }
    
    // Test known mirror pairs
    struct {
        FriBidiChar original;
        FriBidiChar expected_mirror;
    } known_mirrors[] = {
        {0x0028, 0x0029}, // ( -> )
        {0x0029, 0x0028}, // ) -> (
        {0x005B, 0x005D}, // [ -> ]
        {0x005D, 0x005B}, // ] -> [
        {0x007B, 0x007D}, // { -> }
        {0x007D, 0x007B}, // } -> {
        {0x003C, 0x003E}, // < -> >
        {0x003E, 0x003C}, // > -> <
        {0x00AB, 0x00BB}, // « -> »
        {0x00BB, 0x00AB}, // » -> «
        {0x2018, 0x2019}, // ' -> '
        {0x2019, 0x2018}, // ' -> '
        {0x201C, 0x201D}, // " -> "
        {0x201D, 0x201C}, // " -> "
        {0x2039, 0x203A}, // ‹ -> ›
        {0x203A, 0x2039}, // › -> ‹
        {0x2045, 0x2046}, // ⁅ -> ⁆
        {0x2046, 0x2045}, // ⁆ -> ⁅
        {0x207D, 0x207E}, // ⁽ -> ⁾
        {0x207E, 0x207D}, // ⁾ -> ⁽
        {0x208D, 0x208E}, // ₍ -> ₎
        {0x208E, 0x208D}, // ₎ -> ₍
        {0x2329, 0x232A}, // 〈 -> 〉
        {0x232A, 0x2329}, // 〉 -> 〈
        {0x2768, 0x2769}, // ❨ -> ❩
        {0x2769, 0x2768}, // ❩ -> ❨
        {0x276A, 0x276B}, // ❪ -> ❫
        {0x276B, 0x276A}, // ❫ -> ❪
        {0x276C, 0x276D}, // ❬ -> ❭
        {0x276D, 0x276C}, // ❭ -> ❬
        {0x276E, 0x276F}, // ❮ -> ❯
        {0x276F, 0x276E}, // ❯ -> ❮
        {0x2770, 0x2771}, // ❰ -> ❱
        {0x2771, 0x2770}, // ❱ -> ❰
        {0x2772, 0x2773}, // ❲ -> ❳
        {0x2773, 0x2772}, // ❳ -> ❲
        {0x2774, 0x2775}, // ❴ -> ❵
        {0x2775, 0x2774}, // ❵ -> ❴
        {0x27C5, 0x27C6}, // ⟅ -> ⟆
        {0x27C6, 0x27C5}, // ⟆ -> ⟅
        {0x27E6, 0x27E7}, // ⟦ -> ⟧
        {0x27E7, 0x27E6}, // ⟧ -> ⟦
        {0x27E8, 0x27E9}, // ⟨ -> ⟩
        {0x27E9, 0x27E8}, // ⟩ -> ⟨
        {0x27EA, 0x27EB}, // ⟪ -> ⟫
        {0x27EB, 0x27EA}, // ⟫ -> ⟪
        {0x27EC, 0x27ED}, // ⟬ -> ⟭
        {0x27ED, 0x27EC}, // ⟭ -> ⟬
        {0x27EE, 0x27EF}, // ⟮ -> ⟯
        {0x27EF, 0x27EE}, // ⟯ -> ⟮
        {0x2983, 0x2984}, // ⦃ -> ⦄
        {0x2984, 0x2983}, // ⦄ -> ⦃
        {0x2985, 0x2986}, // ⦅ -> ⦆
        {0x2986, 0x2985}, // ⦆ -> ⦅
        {0x2987, 0x2988}, // ⦇ -> ⦈
        {0x2988, 0x2987}, // ⦈ -> ⦇
        {0x2989, 0x298A}, // ⦉ -> ⦊
        {0x298A, 0x2989}, // ⦊ -> ⦉
        {0x298B, 0x298C}, // ⦋ -> ⦌
        {0x298C, 0x298B}, // ⦌ -> ⦋
        {0x298D, 0x2990}, // ⦍ -> ⦐
        {0x2990, 0x298D}, // ⦐ -> ⦍
        {0x298E, 0x298F}, // ⦎ -> ⦏
        {0x298F, 0x298E}, // ⦏ -> ⦎
        {0x2991, 0x2992}, // ⦑ -> ⦒
        {0x2992, 0x2991}, // ⦒ -> ⦑
        {0x2993, 0x2994}, // ⦓ -> ⦔
        {0x2994, 0x2993}, // ⦔ -> ⦓
        {0x2995, 0x2996}, // ⦕ -> ⦖
        {0x2996, 0x2995}, // ⦖ -> ⦕
        {0x2997, 0x2998}, // ⦗ -> ⦘
        {0x2998, 0x2997}  // ⦘ -> ⦗
    };
    
    size_t mirror_count = sizeof(known_mirrors) / sizeof(known_mirrors[0]);
    for (size_t i = 0; i < mirror_count; i++) {
        FriBidiChar mirrored;
        fribidi_boolean has_mirror = fribidi_get_mirror_char(known_mirrors[i].original, &mirrored);
        
        // Verify expected mirroring
        if (has_mirror && mirrored != known_mirrors[i].expected_mirror) {
            // Mirror table inconsistency detected
        }
    }
    
    // Test edge cases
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
        FriBidiChar mirrored;
        
        // Test edge cases for crashes or unexpected behavior
        fribidi_get_mirror_char(edge_cases[i], &mirrored);
        fribidi_get_mirror_char(edge_cases[i], NULL);
    }
    
    // Test characters that should NOT have mirrors
    FriBidiChar no_mirror_chars[] = {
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
        0x0030  // Digit zero
    };
    
    size_t no_mirror_count = sizeof(no_mirror_chars) / sizeof(no_mirror_chars[0]);
    for (size_t i = 0; i < no_mirror_count; i++) {
        FriBidiChar mirrored;
        fribidi_boolean has_mirror = fribidi_get_mirror_char(no_mirror_chars[i], &mirrored);
        
        // These characters should not have mirrors
        if (has_mirror) {
            // Unexpected mirror found - potential logic error
        }
    }
    
    return 0;
}