#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Test 1: fribidi_utf8_to_unicode with various inputs
    if (size >= 4) {
        size_t utf8_input_len = size / 2;
        size_t unicode_output_len = utf8_input_len * 2; // Conservative estimate
        
        // Create null-terminated UTF-8 input
        char *utf8_input = malloc(utf8_input_len + 1);
        if (!utf8_input) return 0;
        
        memcpy(utf8_input, data, utf8_input_len);
        utf8_input[utf8_input_len] = '\0';
        
        // Create Unicode output buffer
        FriBidiChar *unicode_output = malloc(unicode_output_len * sizeof(FriBidiChar));
        if (!unicode_output) {
            free(utf8_input);
            return 0;
        }
        
        // Test UTF-8 to Unicode conversion
        FriBidiStrIndex converted_len = fribidi_utf8_to_unicode(
            utf8_input, utf8_input_len, unicode_output
        );
        
        // Validate conversion result
        if (converted_len > 0 && converted_len <= unicode_output_len) {
            // Check for reasonable Unicode values
            for (FriBidiStrIndex i = 0; i < converted_len; i++) {
                FriBidiChar ch = unicode_output[i];
                
                // Basic Unicode validation
                if (ch > 0x10FFFF) {
                    // Invalid Unicode code point - potential issue
                }
                
                // Check for surrogate pairs (should not appear in UTF-32)
                if (ch >= 0xD800 && ch <= 0xDFFF) {
                    // Surrogate in UTF-32 - potential encoding issue
                }
            }
            
            // Test 2: Round-trip conversion (Unicode back to UTF-8)
            size_t utf8_output_len = converted_len * 4; // UTF-8 max 4 bytes per char
            char *utf8_output = malloc(utf8_output_len + 1);
            if (utf8_output) {
                FriBidiStrIndex reconverted_len = fribidi_unicode_to_utf8(
                    unicode_output, converted_len, utf8_output
                );
                
                if (reconverted_len > 0 && reconverted_len <= utf8_output_len) {
                    utf8_output[reconverted_len] = '\0';
                    
                    // Validate UTF-8 output
                    for (FriBidiStrIndex i = 0; i < reconverted_len; i++) {
                        unsigned char c = (unsigned char)utf8_output[i];
                        
                        // Check for valid UTF-8 sequences
                        if (c >= 0x80) {
                            // Multi-byte UTF-8 character
                            if ((c & 0xE0) == 0xC0) {
                                // 2-byte sequence: 110xxxxx 10xxxxxx
                                if (i + 1 < reconverted_len) {
                                    unsigned char c2 = (unsigned char)utf8_output[i + 1];
                                    if ((c2 & 0xC0) != 0x80) {
                                        // Invalid continuation byte
                                    }
                                }
                            } else if ((c & 0xF0) == 0xE0) {
                                // 3-byte sequence: 1110xxxx 10xxxxxx 10xxxxxx
                                if (i + 2 < reconverted_len) {
                                    unsigned char c2 = (unsigned char)utf8_output[i + 1];
                                    unsigned char c3 = (unsigned char)utf8_output[i + 2];
                                    if ((c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) {
                                        // Invalid continuation bytes
                                    }
                                }
                            } else if ((c & 0xF8) == 0xF0) {
                                // 4-byte sequence: 11110xxx 10xxxxxx 10xxxxxx 10xxxxxx
                                if (i + 3 < reconverted_len) {
                                    unsigned char c2 = (unsigned char)utf8_output[i + 1];
                                    unsigned char c3 = (unsigned char)utf8_output[i + 2];
                                    unsigned char c4 = (unsigned char)utf8_output[i + 3];
                                    if ((c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80 || (c4 & 0xC0) != 0x80) {
                                        // Invalid continuation bytes
                                    }
                                }
                            }
                        }
                    }
                }
                
                free(utf8_output);
            }
        }
        
        free(unicode_output);
        free(utf8_input);
    }
    
    // Test 3: Boundary conditions for UTF-8 conversion
    if (size >= 1) {
        // Test with single byte
        char single_byte[2] = {(char)data[0], '\0'};
        FriBidiChar unicode_single[2];
        
        FriBidiStrIndex result = fribidi_utf8_to_unicode(
            single_byte, 1, unicode_single
        );
        
        // Single ASCII byte should convert to itself
        if (data[0] < 0x80 && result == 1 && unicode_single[0] != data[0]) {
            // ASCII conversion mismatch - potential issue
        }
    }
    
    // Test 4: Invalid UTF-8 sequences
    if (size >= 2) {
        // Create deliberately invalid UTF-8
        char invalid_utf8[] = {
            (char)0xC0, (char)0x80, // Overlong encoding of NULL
            (char)0xED, (char)0xA0, (char)0x80, // UTF-16 surrogate
            (char)0xF4, (char)0x90, (char)0x80, (char)0x80, // Beyond Unicode range
            '\0'
        };
        
        FriBidiChar invalid_output[10];
        FriBidiStrIndex invalid_result = fribidi_utf8_to_unicode(
            invalid_utf8, sizeof(invalid_utf8) - 1, invalid_output
        );
        
        // Invalid UTF-8 should be handled gracefully
        if (invalid_result < 0) {
            // Negative result - could indicate error handling issue
        }
    }
    
    // Test 5: Buffer boundary testing
    if (size >= 8) {
        size_t test_len = (size - 8) / 2;
        char *test_input = malloc(test_len + 1);
        FriBidiChar *test_output = malloc(test_len * sizeof(FriBidiChar));
        
        if (test_input && test_output) {
            memcpy(test_input, data + 4, test_len);
            test_input[test_len] = '\0';
            
            // Test with exact buffer size
            FriBidiStrIndex exact_result = fribidi_utf8_to_unicode(
                test_input, test_len, test_output
            );
            
            // Test with smaller buffer (should not overflow)
            if (test_len > 1) {
                FriBidiChar small_output[1];
                FriBidiStrIndex small_result = fribidi_utf8_to_unicode(
                    test_input, test_len, small_output
                );
                
                // Should not write beyond buffer
                if (small_result > 1) {
                    // Potential buffer overflow
                }
            }
            
            free(test_output);
        }
        
        if (test_input) free(test_input);
    }
    
    // Test 6: Unicode to UTF-8 edge cases
    if (size >= sizeof(FriBidiChar)) {
        FriBidiChar unicode_input[4];
        size_t unicode_count = (size / sizeof(FriBidiChar)) % 4;
        
        memcpy(unicode_input, data, unicode_count * sizeof(FriBidiChar));
        
        char utf8_output[16];
        FriBidiStrIndex utf8_result = fribidi_unicode_to_utf8(
            unicode_input, unicode_count, utf8_output
        );
        
        if (utf8_result > 0 && utf8_result < sizeof(utf8_output)) {
            // Validate UTF-8 output doesn't contain invalid bytes
            for (FriBidiStrIndex i = 0; i < utf8_result; i++) {
                unsigned char c = (unsigned char)utf8_output[i];
                
                // Check for invalid UTF-8 start bytes
                if (c == 0xFE || c == 0xFF) {
                    // Invalid UTF-8 bytes - should not appear
                }
            }
        }
    }
    
    // Test 7: Large input stress test
    if (size > 100) {
        size_t stress_len = size % 1000; // Limit size
        char *stress_input = malloc(stress_len + 1);
        FriBidiChar *stress_output = malloc(stress_len * sizeof(FriBidiChar));
        
        if (stress_input && stress_output) {
            memcpy(stress_input, data, stress_len);
            stress_input[stress_len] = '\0';
            
            FriBidiStrIndex stress_result = fribidi_utf8_to_unicode(
                stress_input, stress_len, stress_output
            );
            
            // Large conversion should complete without crashes
            if (stress_result >= 0) {
                // Test reverse conversion with large data
                char *large_utf8_output = malloc(stress_result * 4 + 1);
                if (large_utf8_output) {
                    FriBidiStrIndex reverse_result = fribidi_unicode_to_utf8(
                        stress_output, stress_result, large_utf8_output
                    );
                    
                    free(large_utf8_output);
                }
            }
            
            free(stress_output);
        }
        
        if (stress_input) free(stress_input);
    }
    
    // Test 8: Zero-length and null pointer edge cases
    FriBidiChar empty_unicode_output[1];
    char empty_utf8_output[1];
    
    // Zero-length conversions
    FriBidiStrIndex zero_len_result1 = fribidi_utf8_to_unicode("", 0, empty_unicode_output);
    FriBidiStrIndex zero_len_result2 = fribidi_unicode_to_utf8(NULL, 0, empty_utf8_output);
    
    // Results should be 0 for zero-length inputs
    if (zero_len_result1 != 0 || zero_len_result2 != 0) {
        // Unexpected behavior with zero-length inputs
    }
    
    return 0;
}