#include <stddef.h>
#include <stdint.h>
#include <string>
#include <climits>
#include "re2/re2.h"
#include "re2/regexp.h"

// Priority 5: PushRepetition - Critical for ReDoS attacks  
// Vulnerability: regex_complexity, HIGH risk
// Target: Repetition quantifiers {n,m} with potential integer overflow
// Goal: Find ReDoS, exponential backtracking, memory exhaustion

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 1000) {
        return 0;
    }

    // Convert to string
    std::string input(reinterpret_cast<const char*>(data), size);
    
    try {
        // Test 1: Nested quantifiers - classic ReDoS pattern
        std::string nested_pattern = "(a+)+b";
        if (size > 10) {
            // Inject fuzz data into nested pattern
            nested_pattern = "(" + input.substr(0, size/3) + "+)+" + input.substr(size/3, size/3);
        }
        RE2 nested_re(nested_pattern);
        if (nested_re.ok()) {
            std::string test_text = input;
            nested_re.PartialMatch(test_text, nested_re);
        }

        // Test 2: Large repetition counts - target integer overflow
        if (size >= 8) {
            std::string large_rep = input.substr(0, 2) + "{999999,1000000}";
            RE2 large_re(large_rep);
            if (large_re.ok()) {
                std::string test = "aa";
                large_re.PartialMatch(test, large_re);
            }
        }

        // Test 3: Complex alternation with repetition
        std::string complex_pattern = "(";
        for (size_t i = 0; i < std::min(size, (size_t)50); i++) {
            if (i > 0) complex_pattern += "|";
            char c = (char)(data[i] % 94 + 33); // printable chars
            complex_pattern += c;
        }
        complex_pattern += ")*";
        RE2 complex_re(complex_pattern);

        // Test 4: Exponential alternation - (a|a)*b
        if (size > 5) {
            std::string expo_pattern = "(";
            std::string base_char(1, (char)(data[0] % 26 + 'a'));
            for (size_t i = 1; i < std::min(size/2, (size_t)20); i++) {
                if (i > 1) expo_pattern += "|";
                expo_pattern += base_char;
            }
            expo_pattern += ")*" + std::string(1, (char)(data[size-1] % 26 + 'a'));
            RE2 expo_re(expo_pattern);
            if (expo_re.ok()) {
                // Create pathological input
                std::string pathological = std::string(std::min(size, (size_t)100), base_char[0]);
                pathological += "x"; // non-matching suffix
                expo_re.PartialMatch(pathological, expo_re);
            }
        }

        // Test 5: Catastrophic backtracking pattern
        if (size > 8) {
            std::string backtrack_pattern = "(a+)+b";
            RE2 backtrack_re(backtrack_pattern);
            if (backtrack_re.ok()) {
                std::string pathological_input = std::string(std::min(size, (size_t)50), 'a') + "c";
                backtrack_re.PartialMatch(pathological_input, backtrack_re);
            }
        }

        // Test 6: Fuzz direct repetition parsing
        std::string rep_pattern = std::string(1, (char)(data[0] % 26 + 'a'));
        if (size >= 6) {
            // Extract potential numbers from fuzz input
            uint32_t min_val = 0;
            uint32_t max_val = 0;
            if (size >= 8) {
                memcpy(&min_val, data + 2, 4);
                memcpy(&max_val, data + size - 4, 4);
                min_val = min_val % 10000; // reasonable limit
                max_val = max_val % 10000;
                if (min_val > max_val) std::swap(min_val, max_val);
            }
            
            rep_pattern += "{" + std::to_string(min_val) + "," + std::to_string(max_val) + "}";
            RE2 rep_re(rep_pattern);
        }

        // Test 7: Deeply nested groups
        std::string deep_pattern = "";
        size_t nest_depth = std::min(size, (size_t)30);
        for (size_t i = 0; i < nest_depth; i++) {
            deep_pattern += "(?:";
        }
        deep_pattern += "a";
        for (size_t i = 0; i < nest_depth; i++) {
            deep_pattern += ")*";
        }
        RE2 deep_re(deep_pattern);

    } catch (...) {
        return 0;
    }

    return 0;
}