#include <stddef.h>
#include <stdint.h>
#include <string>
#include "re2/re2.h"

// Priority 4: ParseCharClass - Character class expression parsing
// Vulnerability: input_validation, HIGH risk
// Target: Complex state machine for character ranges, Unicode handling
// Goal: Find buffer overflows in range processing, Unicode issues

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 2000) {
        return 0;
    }

    std::string input(reinterpret_cast<const char*>(data), size);

    try {
        // Test 1: Basic character class patterns
        std::vector<std::string> charclass_patterns = {
            "[" + input + "]",
            "[^" + input + "]",  // negated class
            "[\\" + input + "]", // escaped sequences
        };

        for (const auto& pattern : charclass_patterns) {
            RE2 re(pattern);
            if (re.ok()) {
                std::string test_str = "abcdefg123";
                re.PartialMatch(test_str, re);
            }
        }

        // Test 2: Character ranges - potential for integer overflow
        if (size >= 6) {
            for (size_t i = 0; i < size - 2; i += 3) {
                char start = data[i];
                char end = data[i + 2];
                std::string range_pattern = "[" + std::string(1, start) + "-" + std::string(1, end) + "]";
                RE2 range_re(range_pattern);
            }
        }

        // Test 3: Complex nested character classes
        std::string complex_charclass = "[[:" + input.substr(0, std::min(size, (size_t)50)) + ":]]";
        RE2 complex_re(complex_charclass);

        // Test 4: Unicode character class stress test
        std::vector<std::string> unicode_patterns = {
            "[\\p{" + input.substr(0, std::min(size/4, (size_t)20)) + "}]",
            "[\\P{" + input.substr(0, std::min(size/4, (size_t)20)) + "}]",
            "[\\x{" + input.substr(0, std::min(size/4, (size_t)8)) + "}]"
        };

        for (const auto& pattern : unicode_patterns) {
            RE2 unicode_re(pattern);
        }

        // Test 5: Malformed character classes - parser confusion
        std::vector<std::string> malformed = {
            "[" + input,                    // unclosed
            input + "]",                    // no opening
            "[[" + input + "]]",           // double brackets
            "[" + input + "[" + input + "]", // nested
            "[" + input + "\\",            // trailing escape
        };

        for (const auto& pattern : malformed) {
            RE2 malformed_re(pattern);
        }

        // Test 6: Large character classes - memory stress
        if (size > 50) {
            std::string large_class = "[";
            for (size_t i = 0; i < std::min(size, (size_t)1000); i++) {
                char c = data[i] % 94 + 33; // printable ASCII
                large_class += c;
                if (i > 0 && i % 20 == 0) {
                    large_class += "-" + std::string(1, (char)((c + 10) % 94 + 33));
                }
            }
            large_class += "]";
            RE2 large_re(large_class);
        }

        // Test 7: POSIX character classes with fuzz data
        std::vector<std::string> posix_classes = {
            "alnum", "alpha", "blank", "cntrl", "digit", "graph",
            "lower", "print", "punct", "space", "upper", "xdigit"
        };
        
        for (const auto& posix_class : posix_classes) {
            std::string pattern = "[:" + posix_class + ":]";
            // Inject fuzz data into POSIX class name
            if (size > 5) {
                pattern = "[:" + input.substr(0, std::min(size/4, (size_t)15)) + ":]";
            }
            RE2 posix_re(pattern);
        }

        // Test 8: Character class ranges with various encodings
        if (size >= 4) {
            for (size_t i = 0; i < size - 3; i++) {
                // Create potentially problematic ranges
                unsigned char c1 = data[i];
                unsigned char c2 = data[i + 3];
                std::string encoding_pattern = "[\\x" + 
                    std::to_string(c1) + "-\\x" + std::to_string(c2) + "]";
                RE2 encoding_re(encoding_pattern);
            }
        }

        // Test 9: Mixed ASCII and Unicode in character classes
        std::string mixed_pattern = "[a-z\\p{L}\\x{" + 
            input.substr(0, std::min(size/8, (size_t)4)) + "}]";
        RE2 mixed_re(mixed_pattern);

    } catch (...) {
        return 0;
    }

    return 0;
}