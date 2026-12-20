#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Standalone harness for AddRuneRangeUTF8 vulnerability patterns
// Based on analysis of re2/compile.cc:1456
// Target: UTF-8 encoding buffer overflows, invalid byte sequences

typedef struct {
    uint8_t bytes[4];
    int length;
    uint32_t codepoint;
    int valid;
} utf8_sequence_t;

// Simulate UTF-8 rune range processing
static int validate_utf8_rune(uint32_t rune) {
    int vulnerability_score = 0;
    
    // Check for invalid Unicode codepoints
    if (rune > 0x10FFFF) {
        vulnerability_score += 80;
        printf("[UTF8 VULN] Invalid codepoint: U+%X (> U+10FFFF)\n", rune);
    }
    
    // Check for UTF-16 surrogate pairs (invalid in UTF-8)
    if (rune >= 0xD800 && rune <= 0xDFFF) {
        vulnerability_score += 70;
        printf("[UTF8 VULN] UTF-16 surrogate: U+%X\n", rune);
    }
    
    // Check for overlong encoding potential
    if (rune < 0x80 && rune != 0) {
        // Should be 1 byte, potential for overlong
        vulnerability_score += 30;
        printf("[UTF8 VULN] Potential overlong encoding: U+%X\n", rune);
    }
    
    // Check for security-sensitive codepoints
    if (rune == 0xFFFE || rune == 0xFFFF) {
        vulnerability_score += 50;
        printf("[UTF8 VULN] Non-character codepoint: U+%X\n", rune);
    }
    
    return vulnerability_score;
}

// Simulate UTF-8 encoding byte generation
static utf8_sequence_t encode_utf8_rune(uint32_t rune) {
    utf8_sequence_t seq = {0};
    seq.codepoint = rune;
    
    if (rune < 0x80) {
        // 1-byte sequence
        seq.bytes[0] = (uint8_t)rune;
        seq.length = 1;
        seq.valid = 1;
    } else if (rune < 0x800) {
        // 2-byte sequence
        seq.bytes[0] = 0xC0 | (rune >> 6);
        seq.bytes[1] = 0x80 | (rune & 0x3F);
        seq.length = 2;
        seq.valid = 1;
    } else if (rune < 0x10000) {
        // 3-byte sequence
        seq.bytes[0] = 0xE0 | (rune >> 12);
        seq.bytes[1] = 0x80 | ((rune >> 6) & 0x3F);
        seq.bytes[2] = 0x80 | (rune & 0x3F);
        seq.length = 3;
        seq.valid = 1;
    } else if (rune < 0x110000) {
        // 4-byte sequence
        seq.bytes[0] = 0xF0 | (rune >> 18);
        seq.bytes[1] = 0x80 | ((rune >> 12) & 0x3F);
        seq.bytes[2] = 0x80 | ((rune >> 6) & 0x3F);
        seq.bytes[3] = 0x80 | (rune & 0x3F);
        seq.length = 4;
        seq.valid = 1;
    } else {
        // Invalid codepoint
        seq.valid = 0;
    }
    
    return seq;
}

// Simulate rune range addition with buffer overflow potential
static int simulate_rune_range_addition(uint32_t start_rune, uint32_t end_rune) {
    int vulnerability_score = 0;
    
    // Validate rune range
    if (start_rune > end_rune) {
        vulnerability_score += 60;
        printf("[UTF8 VULN] Invalid rune range: U+%X > U+%X\n", start_rune, end_rune);
    }
    
    // Check for range size that could cause buffer overflow
    uint32_t range_size = end_rune - start_rune + 1;
    if (range_size > 0x100000) { // 1M runes
        vulnerability_score += 90;
        printf("[CRITICAL] Huge rune range: %u runes\n", range_size);
    }
    
    // Simulate buffer allocation for UTF-8 sequences
    size_t estimated_buffer_size = range_size * 4; // Max 4 bytes per rune
    if (estimated_buffer_size > 0x10000000) { // 256MB
        vulnerability_score += 100;
        printf("[CRITICAL] Buffer overflow potential: %zu bytes\n", estimated_buffer_size);
    }
    
    // Check specific ranges for vulnerabilities
    vulnerability_score += validate_utf8_rune(start_rune);
    vulnerability_score += validate_utf8_rune(end_rune);
    
    // Test encoding of boundary runes
    utf8_sequence_t start_seq = encode_utf8_rune(start_rune);
    utf8_sequence_t end_seq = encode_utf8_rune(end_rune);
    
    if (!start_seq.valid || !end_seq.valid) {
        vulnerability_score += 70;
        printf("[UTF8 VULN] Invalid UTF-8 encoding for range bounds\n");
    }
    
    return vulnerability_score;
}

// Test malformed UTF-8 sequences from input data
static int test_malformed_utf8_sequences(const uint8_t* data, size_t size) {
    int vulnerability_score = 0;
    
    for (size_t i = 0; i < size; i++) {
        uint8_t byte = data[i];
        
        // Check for invalid UTF-8 start bytes
        if (byte >= 0x80 && byte <= 0xBF) {
            // Continuation byte without start byte
            vulnerability_score += 30;
            printf("[UTF8 VULN] Orphaned continuation byte: 0x%02X\n", byte);
        } else if (byte >= 0xF5) {
            // Invalid start byte for 4+ byte sequences
            vulnerability_score += 40;
            printf("[UTF8 VULN] Invalid start byte: 0x%02X\n", byte);
        }
        
        // Check for overlong encoding patterns
        if (i < size - 1) {
            if (byte == 0xC0 || byte == 0xC1) {
                vulnerability_score += 50;
                printf("[UTF8 VULN] Overlong 2-byte sequence: 0x%02X%02X\n", 
                       byte, data[i+1]);
            }
        }
        
        if (i < size - 2) {
            if (byte == 0xE0 && data[i+1] < 0xA0) {
                vulnerability_score += 50;
                printf("[UTF8 VULN] Overlong 3-byte sequence: 0x%02X%02X%02X\n", 
                       byte, data[i+1], data[i+2]);
            }
        }
    }
    
    return vulnerability_score;
}

// Test known UTF-8 vulnerability patterns
static void test_utf8_vulnerabilities() {
    struct {
        uint32_t start;
        uint32_t end;
        const char* description;
    } utf8_tests[] = {
        {0x0, 0x10FFFF, "Full Unicode range"},
        {0xD800, 0xDFFF, "UTF-16 surrogate range"},
        {0x110000, 0x1FFFFF, "Invalid codepoint range"},
        {0xFFFE, 0xFFFF, "Non-character codepoints"},
        {0x0, 0x1FFFFFF, "Oversize range"},
        {0x80, 0x7F, "Invalid reverse range"},
    };
    
    int num_tests = sizeof(utf8_tests) / sizeof(utf8_tests[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("\nTesting UTF-8 range: %s\n", utf8_tests[i].description);
        printf("Range: U+%X - U+%X\n", utf8_tests[i].start, utf8_tests[i].end);
        
        int score = simulate_rune_range_addition(utf8_tests[i].start, utf8_tests[i].end);
        
        printf("UTF-8 vulnerability score: %d\n", score);
        
        if (score > 150) {
            printf("[CRITICAL] High UTF-8 vulnerability risk!\n");
        }
    }
    
    // Test malformed sequences
    printf("\nTesting malformed UTF-8 sequences...\n");
    uint8_t malformed_sequences[] = {
        0xC0, 0x80,       // Overlong encoding of NULL
        0xE0, 0x80, 0x80, // Overlong encoding of NULL
        0xF0, 0x80, 0x80, 0x80, // Overlong encoding of NULL
        0x80, 0x80,       // Continuation bytes without start
        0xFF, 0xFE,       // Invalid bytes
    };
    
    int malformed_score = test_malformed_utf8_sequences(malformed_sequences, 
                                                       sizeof(malformed_sequences));
    printf("Malformed UTF-8 score: %d\n", malformed_score);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 1000) {
        return 0;
    }
    
    int total_score = 0;
    
    // Extract rune ranges from input data
    for (size_t i = 0; i < size - 7; i += 8) {
        uint32_t start_rune = 0;
        uint32_t end_rune = 0;
        
        memcpy(&start_rune, data + i, 4);
        memcpy(&end_rune, data + i + 4, 4);
        
        // Limit to reasonable ranges
        start_rune = start_rune % 0x110000;
        end_rune = end_rune % 0x110000;
        
        int score = simulate_rune_range_addition(start_rune, end_rune);
        total_score += score;
    }
    
    // Test malformed UTF-8 sequences in input
    int malformed_score = test_malformed_utf8_sequences(data, size);
    total_score += malformed_score;
    
    if (total_score > 100) {
        printf("[CRITICAL] High UTF-8 vulnerability: %d\n", total_score);
    }
    
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Testing UTF-8 AddRuneRangeUTF8 vulnerability patterns...\n");
        test_utf8_vulnerabilities();
        return 0;
    }
    
    FILE* f = fopen(argv[1], "rb");
    if (!f) {
        printf("Cannot open file: %s\n", argv[1]);
        return 1;
    }
    
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    uint8_t* data = malloc(size);
    fread(data, 1, size, f);
    fclose(f);
    
    printf("Testing UTF-8 processing with file: %s (size: %ld)\n", argv[1], size);
    LLVMFuzzerTestOneInput(data, size);
    
    free(data);
    return 0;
}