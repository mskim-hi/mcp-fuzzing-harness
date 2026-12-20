#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>
#include "re2/re2.h"

// Priority 5: DFA::SearchDFA - Core DFA search execution
// Vulnerability: memory_management, HIGH risk
// Target: Heavy memory allocation, state cache exploitation
// Goal: Find memory exhaustion, state explosion attacks

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > 5000) {
        return 0;
    }

    // Split input: first part for pattern, second for text
    size_t pattern_len = std::min(size / 2, (size_t)1000);
    size_t text_len = size - pattern_len;
    
    std::string pattern(reinterpret_cast<const char*>(data), pattern_len);
    std::string text(reinterpret_cast<const char*>(data + pattern_len), text_len);

    try {
        // Test 1: Basic DFA search with various anchor modes
        RE2 re(pattern);
        if (re.ok()) {
            // Test different anchor modes to trigger different DFA paths
            absl::string_view text_view(text);
            absl::string_view submatch[10];
            
            // UNANCHORED search - triggers forward first-match DFA
            re.Match(text_view, 0, text.length(), RE2::UNANCHORED, submatch, 1);
            
            // ANCHOR_START search 
            re.Match(text_view, 0, text.length(), RE2::ANCHOR_START, submatch, 1);
            
            // ANCHOR_BOTH search - triggers forward longest-match DFA
            re.Match(text_view, 0, text.length(), RE2::ANCHOR_BOTH, submatch, 1);
        }

        // Test 2: State explosion with large character classes
        if (pattern_len > 5) {
            std::string explosion_pattern = "[";
            for (size_t i = 0; i < std::min(pattern_len, (size_t)200); i++) {
                char c = (char)(data[i] % 94 + 33); // printable ASCII
                explosion_pattern += c;
                if (i > 0 && i % 10 == 0) explosion_pattern += "-"; // add ranges
            }
            explosion_pattern += "]*";
            
            RE2 explosion_re(explosion_pattern);
            if (explosion_re.ok()) {
                explosion_re.PartialMatch(text, explosion_re);
            }
        }

        // Test 3: Memory pressure with large input text
        if (text_len > 100) {
            std::string simple_pattern = "a.*b";
            RE2 simple_re(simple_pattern);
            if (simple_re.ok()) {
                // Create large text to stress DFA state cache
                std::string large_text = text;
                while (large_text.length() < 10000 && large_text.length() < size * 2) {
                    large_text += text;
                }
                simple_re.PartialMatch(large_text, simple_re);
            }
        }

        // Test 4: Complex DFA with many states
        if (size > 20) {
            std::string complex_pattern = "";
            for (size_t i = 0; i < std::min(size / 4, (size_t)50); i++) {
                if (i > 0) complex_pattern += "|";
                // Create unique alternatives to force many DFA states
                complex_pattern += std::string(1, 'a' + (i % 26));
                for (size_t j = 1; j < std::min((size_t)5, size - i); j++) {
                    complex_pattern += std::string(1, (char)(data[i + j] % 26 + 'a'));
                }
            }
            
            RE2 complex_re(complex_pattern);
            if (complex_re.ok()) {
                complex_re.PartialMatch(text, complex_re);
            }
        }

        // Test 5: UTF-8 stress testing with DFA
        std::string utf8_pattern = "[\\x{00}-\\x{FF}]*";
        RE2 utf8_re(utf8_pattern);
        if (utf8_re.ok()) {
            utf8_re.PartialMatch(text, utf8_re);
        }

        // Test 6: Trigger DFA cache flush with varying patterns
        for (int i = 0; i < 3; i++) {
            std::string var_pattern = pattern;
            if (var_pattern.length() > 0) {
                var_pattern[0] = (char)((var_pattern[0] + i) % 256);
            }
            
            RE2 var_re(var_pattern);
            if (var_re.ok()) {
                var_re.PartialMatch(text, var_re);
            }
        }

        // Test 7: Multiple capture groups (stress submatch handling)
        if (pattern_len > 10) {
            std::string capture_pattern = "(";
            for (size_t i = 0; i < std::min(pattern_len / 3, (size_t)20); i++) {
                if (i > 0) capture_pattern += ")(";
                capture_pattern += std::string(1, (char)(data[i] % 26 + 'a')) + "*";
            }
            capture_pattern += ")";
            
            RE2 capture_re(capture_pattern);
            if (capture_re.ok()) {
                std::vector<std::string> captures;
                captures.resize(10);
                absl::string_view text_view(text);
                absl::string_view submatch[11];
                capture_re.Match(text_view, 0, text.length(), RE2::UNANCHORED, submatch, 11);
            }
        }

    } catch (...) {
        return 0;
    }

    return 0;
}