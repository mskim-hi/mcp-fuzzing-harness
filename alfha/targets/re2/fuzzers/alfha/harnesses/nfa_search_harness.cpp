#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>
#include "re2/re2.h"

// Priority 4: NFA::Search - NFA-based pattern matching
// Vulnerability: memory_management, HIGH risk
// Target: Thread array allocation, capture group handling
// Goal: Find memory exhaustion with complex patterns

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > 4000) {
        return 0;
    }

    // Split input for pattern and text
    size_t pattern_len = std::min(size / 3, (size_t)800);
    size_t text_len = size - pattern_len;
    
    std::string pattern(reinterpret_cast<const char*>(data), pattern_len);
    std::string text(reinterpret_cast<const char*>(data + pattern_len), text_len);

    try {
        // Test 1: Force NFA execution with complex patterns
        // RE2 falls back to NFA for complex patterns that can't be handled by DFA
        RE2::Options nfa_opts;
        nfa_opts.set_max_mem(1024); // Low memory limit to force NFA usage
        
        RE2 nfa_re(pattern, nfa_opts);
        if (nfa_re.ok()) {
            // Basic NFA search
            std::string result;
            nfa_re.PartialMatch(text, nfa_re, &result);
            
            // Test with multiple capture groups (stresses thread allocation)
            std::vector<std::string> captures(20);
            nfa_re.PartialMatch(text, nfa_re, &captures[0], &captures[1], 
                               &captures[2], &captures[3], &captures[4]);
        }

        // Test 2: Patterns with many capture groups (thread explosion)
        if (pattern_len > 10) {
            std::string many_captures = "";
            size_t num_groups = std::min(pattern_len / 3, (size_t)50);
            for (size_t i = 0; i < num_groups; i++) {
                many_captures += "(";
                if (i < pattern.length()) {
                    many_captures += pattern[i];
                } else {
                    many_captures += "a";
                }
                many_captures += "*)";
            }
            
            RE2 capture_re(many_captures, nfa_opts);
            if (capture_re.ok()) {
                capture_re.PartialMatch(text, capture_re);
            }
        }

        // Test 3: Alternation with many branches (NFA state explosion)
        std::string alt_pattern = "(";
        size_t alt_count = std::min(size / 4, (size_t)100);
        for (size_t i = 0; i < alt_count; i++) {
            if (i > 0) alt_pattern += "|";
            char c = (char)(data[i % size] % 26 + 'a');
            alt_pattern += std::string(3, c); // repeated chars
        }
        alt_pattern += ")*";
        
        RE2 alt_re(alt_pattern, nfa_opts);
        if (alt_re.ok()) {
            alt_re.PartialMatch(text, alt_re);
        }

        // Test 4: Nested quantifiers (forces NFA, thread proliferation)
        if (size > 8) {
            std::string nested_quant = "";
            for (size_t i = 0; i < std::min(size / 8, (size_t)10); i++) {
                nested_quant += "(";
                nested_quant += std::string(1, (char)(data[i] % 26 + 'a'));
                nested_quant += "+)*";
            }
            
            RE2 nested_re(nested_quant, nfa_opts);
            if (nested_re.ok()) {
                // Create pathological input for nested quantifiers
                std::string pathological = "";
                for (size_t i = 0; i < std::min(text_len, (size_t)200); i++) {
                    pathological += (char)(data[pattern_len + i] % 26 + 'a');
                }
                nested_re.PartialMatch(pathological, nested_re);
            }
        }

        // Test 5: Backreferences simulation (complex NFA patterns)
        std::string backref_sim = "(" + pattern.substr(0, std::min(pattern_len/4, (size_t)10)) + ").*\\1";
        RE2 backref_re(backref_sim, nfa_opts);
        if (backref_re.ok()) {
            backref_re.PartialMatch(text, backref_re);
        }

        // Test 6: Large input text (memory pressure on NFA threads)
        if (text_len > 100) {
            std::string simple_pattern = "a.*b";
            RE2 simple_re(simple_pattern, nfa_opts);
            if (simple_re.ok()) {
                // Expand text to stress NFA memory
                std::string large_text = text;
                while (large_text.length() < 5000 && large_text.length() < size * 3) {
                    large_text += text;
                }
                simple_re.PartialMatch(large_text, simple_re);
            }
        }

        // Test 7: Unicode patterns (complex character handling in NFA)
        std::string unicode_pattern = "[\\p{L}\\p{N}]*" + 
            pattern.substr(0, std::min(pattern_len/2, (size_t)20));
        RE2 unicode_re(unicode_pattern, nfa_opts);
        if (unicode_re.ok()) {
            unicode_re.PartialMatch(text, unicode_re);
        }

        // Test 8: Case-insensitive NFA (additional processing overhead)
        nfa_opts.set_case_sensitive(false);
        RE2 case_insens_re(pattern, nfa_opts);
        if (case_insens_re.ok()) {
            case_insens_re.PartialMatch(text, case_insens_re);
        }

        // Test 9: Multiple NFA searches with same pattern (reuse stress)
        RE2 reuse_re(pattern, nfa_opts);
        if (reuse_re.ok()) {
            for (int i = 0; i < 5; i++) {
                std::string mod_text = text;
                if (mod_text.length() > i) {
                    mod_text[i % mod_text.length()] = (char)((mod_text[i % mod_text.length()] + i) % 256);
                }
                reuse_re.PartialMatch(mod_text, reuse_re);
            }
        }

    } catch (...) {
        return 0;
    }

    return 0;
}