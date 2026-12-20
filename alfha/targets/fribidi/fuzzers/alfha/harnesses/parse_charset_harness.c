#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fribidi.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Null-terminate the input to make it a valid string
    char *charset_name = malloc(size + 1);
    if (!charset_name) return 0;
    
    memcpy(charset_name, data, size);
    charset_name[size] = '\0';
    
    // Test 1: Parse the fuzzer-provided charset name
    FriBidiCharSet charset = fribidi_parse_charset(charset_name);
    
    // Test 2: Parse with NULL input (should return NOT_FOUND)
    FriBidiCharSet null_result = fribidi_parse_charset(NULL);
    
    // Test 3: Parse empty string
    FriBidiCharSet empty_result = fribidi_parse_charset("");
    
    // Test 4: Test known valid charset names
    const char *valid_charsets[] = {
        "UTF-8",
        "utf-8",
        "UTF8",
        "utf8",
        "ISO-8859-6", 
        "iso-8859-6",
        "ISO8859-6",
        "iso8859-6",
        "CP1256",
        "cp1256",
        "windows-1256",
        "WINDOWS-1256",
        "ISO-8859-8",
        "iso-8859-8", 
        "ISO8859-8",
        "iso8859-8",
        "CP1255",
        "cp1255",
        "windows-1255",
        "WINDOWS-1255",
        "CapRTL",
        "caprtl",
        "CAPRTL"
    };
    
    size_t valid_count = sizeof(valid_charsets) / sizeof(valid_charsets[0]);
    for (size_t i = 0; i < valid_count; i++) {
        FriBidiCharSet result = fribidi_parse_charset(valid_charsets[i]);
        // Should return valid charset ID, not NOT_FOUND
        if (result == FRIBIDI_CHAR_SET_NOT_FOUND) {
            // Unexpected: known charset not recognized
        }
    }
    
    // Test 5: Test invalid charset names
    const char *invalid_charsets[] = {
        "INVALID_CHARSET",
        "UTF-99",
        "ISO-99999",
        "CP99999",
        "windows-99999",
        "completely_bogus_name",
        "unicode-but-wrong",
        "ascii-extended",
        "\x01\x02\x03\x04", // Binary data
        "charset\x00hidden", // Embedded null
        "very_very_very_very_long_charset_name_that_should_not_exist_anywhere"
    };
    
    size_t invalid_count = sizeof(invalid_charsets) / sizeof(invalid_charsets[0]);
    for (size_t i = 0; i < invalid_count; i++) {
        FriBidiCharSet result = fribidi_parse_charset(invalid_charsets[i]);
        // Should return NOT_FOUND for invalid names
        if (result != FRIBIDI_CHAR_SET_NOT_FOUND) {
            // Unexpected: invalid charset recognized
        }
    }
    
    // Test 6: Test case sensitivity variations
    char *case_variations = malloc(size + 1);
    if (case_variations) {
        memcpy(case_variations, data, size);
        case_variations[size] = '\0';
        
        // Test original
        fribidi_parse_charset(case_variations);
        
        // Convert to uppercase and test
        for (size_t i = 0; i < size; i++) {
            if (case_variations[i] >= 'a' && case_variations[i] <= 'z') {
                case_variations[i] = case_variations[i] - 'a' + 'A';
            }
        }
        fribidi_parse_charset(case_variations);
        
        // Convert to lowercase and test
        for (size_t i = 0; i < size; i++) {
            if (case_variations[i] >= 'A' && case_variations[i] <= 'Z') {
                case_variations[i] = case_variations[i] - 'A' + 'a';
            }
        }
        fribidi_parse_charset(case_variations);
        
        free(case_variations);
    }
    
    // Test 7: Test strings with special characters
    char *special_chars = malloc(size + 10);
    if (special_chars) {
        // Add various special characters to the input
        snprintf(special_chars, size + 9, "%s\n\r\t\0x\xFF", charset_name);
        fribidi_parse_charset(special_chars);
        free(special_chars);
    }
    
    // Test 8: Test very long strings (potential buffer overflow)
    if (size > 0) {
        char *long_string = malloc(10000);
        if (long_string) {
            // Repeat the input to create a very long string
            for (size_t i = 0; i < 9999; i++) {
                long_string[i] = charset_name[i % size];
            }
            long_string[9999] = '\0';
            fribidi_parse_charset(long_string);
            free(long_string);
        }
    }
    
    // Test 9: Test with partial charset names (edge cases)
    const char *partial_names[] = {
        "UTF",
        "UTF-",
        "ISO",
        "ISO-",
        "ISO-8859",
        "ISO-8859-",
        "CP",
        "cp",
        "windows",
        "windows-",
        "Cap",
        "CapR",
        "CapRT"
    };
    
    size_t partial_count = sizeof(partial_names) / sizeof(partial_names[0]);
    for (size_t i = 0; i < partial_count; i++) {
        fribidi_parse_charset(partial_names[i]);
    }
    
    // Test 10: Test with charset aliases and variations
    const char *alias_tests[] = {
        "utf8", "UTF8", "utf-8", "UTF-8",
        "iso88596", "ISO88596", "iso-8859-6", "ISO-8859-6",
        "iso88598", "ISO88598", "iso-8859-8", "ISO-8859-8", 
        "cp1255", "CP1255", "windows1255", "WINDOWS1255",
        "cp1256", "CP1256", "windows1256", "WINDOWS1256",
        "caprtl", "CapRTL", "CAPRTL"
    };
    
    size_t alias_count = sizeof(alias_tests) / sizeof(alias_tests[0]);
    for (size_t i = 0; i < alias_count; i++) {
        fribidi_parse_charset(alias_tests[i]);
    }
    
    // Test 11: Stress test with repeated parsing
    for (int i = 0; i < 100 && size > 0; i++) {
        char stress_name[256];
        size_t copy_size = size < 255 ? size : 255;
        memcpy(stress_name, data, copy_size);
        stress_name[copy_size] = '\0';
        fribidi_parse_charset(stress_name);
    }
    
    free(charset_name);
    return 0;
}