#include <stddef.h>
#include <stdint.h>
#include <string>
#include "re2/re2.h"
#include "re2/regexp.h"

// Priority 4: Regexp::Simplify - AST simplification with tree walking
// Vulnerability: algorithmic_complexity, HIGH risk  
// Target: Complex tree manipulation, potential exponential complexity
// Goal: Find stack overflow in deep recursion, exponential behavior

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 5 || size > 1500) {
        return 0;
    }

    std::string pattern(reinterpret_cast<const char*>(data), size);

    try {
        // Test 1: Parse and simplify basic patterns
        re2::ParseFlags flags = re2::Regexp::LikePerl;
        re2::RegexpStatus status;
        
        re2::Regexp* regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            // Target: Regexp::Simplify - main vulnerability point
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 2: Create deeply nested expressions to trigger stack overflow
        std::string deep_pattern = "";
        size_t nest_depth = std::min(size / 3, (size_t)200);
        
        // Build nested groups: (((...)))
        for (size_t i = 0; i < nest_depth; i++) {
            deep_pattern += "(";
        }
        deep_pattern += "a";
        for (size_t i = 0; i < nest_depth; i++) {
            deep_pattern += ")";
        }
        
        regexp = re2::Regexp::Parse(deep_pattern, flags, &status);
        if (regexp != nullptr) {
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 3: Complex alternations that stress simplification
        std::string alt_pattern = "";
        size_t alt_count = std::min(size / 4, (size_t)100);
        for (size_t i = 0; i < alt_count; i++) {
            if (i > 0) alt_pattern += "|";
            // Create similar but slightly different alternatives
            char base_char = (char)(data[i % size] % 26 + 'a');
            alt_pattern += std::string(1, base_char);
            if (size > i + 1) {
                alt_pattern += std::string(1, (char)(data[(i+1) % size] % 26 + 'a'));
            }
        }
        
        regexp = re2::Regexp::Parse(alt_pattern, flags, &status);
        if (regexp != nullptr) {
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 4: Repetition patterns that could cause exponential simplification
        if (size > 10) {
            std::string rep_pattern = "(";
            for (size_t i = 0; i < std::min(size / 5, (size_t)20); i++) {
                if (i > 0) rep_pattern += "|";
                rep_pattern += std::string(1, (char)(data[i] % 26 + 'a')) + "*";
            }
            rep_pattern += ")+";
            
            regexp = re2::Regexp::Parse(rep_pattern, flags, &status);
            if (regexp != nullptr) {
                re2::Regexp* simplified = regexp->Simplify();
                if (simplified != nullptr) {
                    simplified->Decref();
                }
                regexp->Decref();
            }
        }

        // Test 5: Concatenation chains that stress tree walking
        std::string concat_pattern = "";
        for (size_t i = 0; i < std::min(size, (size_t)300); i++) {
            char c = (char)(data[i] % 26 + 'a');
            concat_pattern += std::string(1, c);
            if (i % 10 == 0 && i > 0) {
                concat_pattern += "?"; // optional operators
            }
        }
        
        regexp = re2::Regexp::Parse(concat_pattern, flags, &status);
        if (regexp != nullptr) {
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 6: Mixed complex patterns
        if (size > 20) {
            std::string mixed_pattern = "(" + 
                pattern.substr(0, size/4) + ")*|(" + 
                pattern.substr(size/4, size/4) + ")+|(" + 
                pattern.substr(size/2, size/4) + ")?";
                
            regexp = re2::Regexp::Parse(mixed_pattern, flags, &status);
            if (regexp != nullptr) {
                re2::Regexp* simplified = regexp->Simplify();
                if (simplified != nullptr) {
                    simplified->Decref();
                }
                regexp->Decref();
            }
        }

        // Test 7: Character class simplification
        std::string charclass_pattern = "[";
        for (size_t i = 0; i < std::min(size, (size_t)200); i++) {
            char c = data[i] % 94 + 33; // printable
            charclass_pattern += c;
        }
        charclass_pattern += "]*";
        
        regexp = re2::Regexp::Parse(charclass_pattern, flags, &status);
        if (regexp != nullptr) {
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 8: Test simplification with different parse flags
        std::vector<re2::ParseFlags> flag_variants = {
            re2::Regexp::POSIX,
            re2::Regexp::LikePerl | re2::Regexp::Latin1,
            re2::Regexp::LikePerl | re2::Regexp::FoldCase,
            re2::Regexp::PerlX | re2::Regexp::PerlClasses
        };

        for (auto test_flags : flag_variants) {
            regexp = re2::Regexp::Parse(pattern, test_flags, &status);
            if (regexp != nullptr) {
                re2::Regexp* simplified = regexp->Simplify();
                if (simplified != nullptr) {
                    simplified->Decref();
                }
                regexp->Decref();
            }
        }

    } catch (...) {
        return 0;
    }

    return 0;
}