#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>
#include "re2/re2.h"

// Priority 4: RE2::FullMatch - Primary entry point for user input
// Vulnerability: input_validation, HIGH risk
// Target: Pattern and text validation, submatch extraction
// Goal: Find input validation issues, buffer overflows in submatch handling

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 3000) {
        return 0;
    }

    // Split input: pattern and text
    size_t split = size / 2;
    std::string pattern(reinterpret_cast<const char*>(data), split);
    std::string text(reinterpret_cast<const char*>(data + split), size - split);

    try {
        // Test 1: Basic FullMatch - core functionality
        if (RE2::FullMatch(text, pattern)) {
            // Match succeeded
        }

        // Test 2: FullMatch with multiple capture groups
        std::string result1, result2, result3;
        RE2::FullMatch(text, pattern, &result1, &result2, &result3);

        // Test 3: FullMatch with numeric capture groups
        int num1 = 0, num2 = 0;
        double dbl1 = 0.0;
        RE2::FullMatch(text, pattern, &num1, &num2, &dbl1);

        // Test 4: FullMatch with various data types
        std::string str_result;
        long long_result = 0;
        unsigned int uint_result = 0;
        float float_result = 0.0f;
        RE2::FullMatch(text, pattern, &str_result, &long_result, &uint_result, &float_result);

        // Test 5: FullMatch with RE2 object (test compilation)
        RE2 re(pattern);
        if (re.ok()) {
            RE2::FullMatch(text, re);
            
            // Test with different RE2 options
            RE2::Options opts;
            opts.set_case_sensitive(false);
            RE2 case_insensitive_re(pattern, opts);
            if (case_insensitive_re.ok()) {
                RE2::FullMatch(text, case_insensitive_re);
            }
            
            opts.set_literal(true);
            RE2 literal_re(pattern, opts);
            if (literal_re.ok()) {
                RE2::FullMatch(text, literal_re);
            }
        }

        // Test 6: Edge cases with empty strings
        RE2::FullMatch("", pattern);
        RE2::FullMatch(text, "");
        RE2::FullMatch("", "");

        // Test 7: FullMatch with very long capture groups array
        std::vector<std::string> captures(50);
        std::string* capture_ptrs[50];
        for (size_t i = 0; i < 50; i++) {
            capture_ptrs[i] = &captures[i];
        }
        // This tests submatch array bounds checking
        if (captures.size() >= 10) {
            RE2::FullMatch(text, pattern, capture_ptrs[0], capture_ptrs[1], 
                          capture_ptrs[2], capture_ptrs[3], capture_ptrs[4]);
        }

        // Test 8: FullMatch with null pointers (edge case handling)
        RE2::FullMatch(text, pattern, (std::string*)nullptr, &result1);

        // Test 9: FullMatch with problematic patterns
        std::vector<std::string> problematic_patterns = {
            pattern + "$",
            "^" + pattern,
            "^" + pattern + "$",
            "(?:" + pattern + ")",
            "(?i)" + pattern,
            "(?s)" + pattern,
            "(?m)" + pattern
        };

        for (const auto& prob_pattern : problematic_patterns) {
            RE2::FullMatch(text, prob_pattern);
        }

        // Test 10: Test with Unicode text and patterns
        if (size > 10) {
            // Create UTF-8 sequences from fuzz data
            std::string utf8_text = text;
            std::string utf8_pattern = pattern;
            
            RE2::FullMatch(utf8_text, utf8_pattern);
            
            // Test case-insensitive Unicode matching
            RE2::Options unicode_opts;
            unicode_opts.set_case_sensitive(false);
            unicode_opts.set_encoding(RE2::Options::EncodingUTF8);
            RE2 unicode_re(utf8_pattern, unicode_opts);
            if (unicode_re.ok()) {
                RE2::FullMatch(utf8_text, unicode_re);
            }
        }

        // Test 11: Stress test with repeated FullMatch calls
        for (int i = 0; i < 5; i++) {
            std::string modified_text = text;
            if (modified_text.length() > 0) {
                modified_text[0] = (char)((modified_text[0] + i) % 256);
            }
            RE2::FullMatch(modified_text, pattern);
        }

    } catch (...) {
        return 0;
    }

    return 0;
}