#include <stddef.h>
#include <stdint.h>
#include <string>
#include <memory>
#include "re2/re2.h"
#include "re2/regexp.h"

// Priority 5: Regexp::Parse - Primary attack surface for regex parsing
// Vulnerability: input_validation, HIGH risk
// Target: Complex parsing logic with multiple states and recursion
// Goal: Find parser confusion, malformed pattern handling, stack overflow

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 10000) {
        return 0;
    }

    // Convert input to string
    std::string pattern(reinterpret_cast<const char*>(data), size);

    try {
        // Test 1: Basic pattern parsing with default options
        re2::Regexp::ParseFlags flags = re2::Regexp::LikePerl;
        re2::RegexpStatus status;
        
        // Direct call to Regexp::Parse (primary target)
        re2::Regexp* regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            // Test simplification which can trigger complex tree walking
            re2::Regexp* simplified = regexp->Simplify();
            if (simplified != nullptr) {
                simplified->Decref();
            }
            regexp->Decref();
        }

        // Test 2: Parse with POSIX flags
        flags = static_cast<re2::Regexp::ParseFlags>(re2::Regexp::PerlX | re2::Regexp::PerlClasses | re2::Regexp::UnicodeGroups);
        regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            regexp->Decref();
        }

        // Test 3: Parse with strict class mode  
        flags = static_cast<re2::Regexp::ParseFlags>(re2::Regexp::ClassNL);
        regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            regexp->Decref();
        }

        // Test 4: Parse with case insensitive
        flags = re2::Regexp::LikePerl | re2::Regexp::FoldCase;
        regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            regexp->Decref();
        }

        // Test 5: Test edge case - very small patterns
        if (size > 0) {
            std::string substr = pattern.substr(0, 1);
            regexp = re2::Regexp::Parse(substr, re2::Regexp::LikePerl, &status);
            if (regexp != nullptr) {
                regexp->Decref();
            }
        }

        // Test 6: Test with Unicode flag combinations that might trigger edge cases
        flags = re2::Regexp::LikePerl | re2::Regexp::Latin1 | re2::Regexp::UnicodeGroups;
        regexp = re2::Regexp::Parse(pattern, flags, &status);
        if (regexp != nullptr) {
            regexp->Decref();
        }

    } catch (...) {
        // Catch any exceptions to prevent crashes
        return 0;
    }

    return 0;
}