#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>
#include <cstring>
#include <algorithm>

// Include RE2 utility headers
#include "util/strutil.h"
#include "util/utf.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* Data, size_t Size) {
    if (Size == 0 || Size > 1024 * 1024) {
        return 0;
    }

    if (Size < 2) {
        return 0;
    }
    
    // Parse input data
    size_t pattern_len = Data[0] % (Size / 2 + 1);
    if (pattern_len == 0) {
        pattern_len = 1;
    }
    if (pattern_len >= Size) {
        pattern_len = Size - 1;
    }
    
    size_t text_start = pattern_len + 1;
    if (text_start >= Size) {
        text_start = Size - 1;
    }
    
    std::string pattern(reinterpret_cast<const char*>(Data + 1), pattern_len);
    std::string text(reinterpret_cast<const char*>(Data + text_start), Size - text_start);
    
    // Sanitize inputs
    if (pattern.empty()) {
        pattern = "test";
    }
    
    // Remove null characters
    pattern.erase(std::remove(pattern.begin(), pattern.end(), '\0'), pattern.end());
    text.erase(std::remove(text.begin(), text.end(), '\0'), text.end());
    
    // Exercise strutil functionality from the target
    std::string prefix = pattern;
    re2::PrefixSuccessor(&prefix);
    
    // Exercise rune functionality
    if (!text.empty()) {
        const char* p = text.c_str();
        
        for (int i = 0; i < 100 && p < text.c_str() + text.length(); ++i) {
            re2::Rune r;
            int consumed = re2::chartorune(&r, p);
            if (r == re2::Runeerror || consumed <= 0) break;
            
            // Test rune conversion functions
            char utf8_buf[re2::UTFmax];
            int utf8_len = re2::runetochar(utf8_buf, &r);
            
            // Test other utf functions
            int full = re2::fullrune(p, consumed);
            
            (void)utf8_len;
            (void)full;
            
            p += consumed;
        }
        
        // Test utflen function
        int total_len = re2::utflen(text.c_str());
        (void)total_len;
    }
    
    // Test basic character operations
    if (!pattern.empty() && pattern.length() < 100) {
        for (size_t i = 0; i < pattern.length(); ++i) {
            char c = pattern[i];
            // Just exercise the compiled code without calling undefined functions
            (void)c;
        }
    }
    
    // Test text processing
    if (!text.empty() && text.length() < 100) {
        for (size_t i = 0; i < text.length(); ++i) {
            char c = text[i];
            // Just exercise the compiled code
            (void)c;
        }
    }
    
    return 0;
}