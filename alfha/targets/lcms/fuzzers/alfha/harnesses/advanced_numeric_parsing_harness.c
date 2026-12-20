#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <float.h>
#include <lcms2.h>

// Comprehensive numeric parsing test cases
static const char* numeric_edge_cases[] = {
    // Basic numbers
    "0", "1", "-1", "0.0", "1.0", "-1.0",
    
    // Scientific notation edge cases
    "1e0", "1e1", "1e-1", "1E0", "1E1", "1E-1",
    "1e+0", "1e+1", "1e-0", "1E+0", "1E+1", "1E-0",
    
    // Large exponents (potential overflow)
    "1e308", "1e309", "1e-308", "1e-309",
    "1e2147483647", "1e-2147483647", "1e2147483648", "1e-2147483648",
    
    // Many digits (precision issues)
    "1.2345678901234567890123456789012345678901234567890",
    "9999999999999999999999999999999999999999999999999999",
    
    // Decimal precision edge cases
    "0.1", "0.01", "0.001", "0.0001", "0.00001",
    "0.123456789012345678901234567890",
    
    // Leading/trailing zeros
    "000123", "123000", "000.123", "123.000",
    "0000000000000000000000000000001",
    
    // Edge values near float limits
    "1.7976931348623157e+308",  // Near DBL_MAX
    "2.2250738585072014e-308",  // Near DBL_MIN
    "4.9406564584124654e-324",  // Near smallest denormal
    
    // Malformed numbers (should be handled gracefully)
    "1.2.3", "1..2", "..", "1.", ".1", "1.e", ".e1",
    "1e", "1e+", "1e-", "1e++1", "1e--1", "1e+-1", "1e-+1",
    "e1", "+e1", "-e1", "e", "E", "+", "-", ".",
    
    // Multiple signs
    "++1", "--1", "+-1", "-+1", "+++1", "---1",
    
    // Non-numeric characters mixed in
    "1a2", "1.2a", "1e2a", "a1", "1a", "12a34",
    
    // Very long numbers
    "1234567890123456789012345678901234567890123456789012345678901234567890",
    
    // Infinity and NaN representations (non-standard)
    "inf", "infinity", "nan", "INF", "INFINITY", "NAN",
    "+inf", "-inf", "+infinity", "-infinity", "+nan", "-nan",
    
    // Zero variations
    "+0", "-0", "0.0", "+0.0", "-0.0", "00", "000",
    "0e0", "0e1", "0e-1", "0.0e0", "0.0e1", "0.0e-1",
    
    // Boundary testing
    "1.0000000000000001", "0.9999999999999999",
};

// Create IT8 data with specific numeric values for testing
static char* create_it8_with_numbers(const char** numbers, size_t count, size_t* out_size) {
    char* buffer = malloc(8192);
    if (!buffer) return NULL;
    
    strcpy(buffer,
        "IT8.7/2\n"
        "DESCRIPTOR \"Numeric Edge Case Test\"\n"
        "SAMPLE_BACKING \"white\"\n"
        "NUMBER_OF_FIELDS 3\n"
        "BEGIN_DATA_FORMAT\n"
        "SAMPLE_ID VAL1 VAL2\n"
        "END_DATA_FORMAT\n");
    
    char temp[128];
    snprintf(temp, sizeof(temp), "NUMBER_OF_SETS %zu\n", count);
    strcat(buffer, temp);
    strcat(buffer, "BEGIN_DATA\n");
    
    for (size_t i = 0; i < count; i++) {
        snprintf(temp, sizeof(temp), "S%zu %s %s\n", 
                i, numbers[i % (sizeof(numeric_edge_cases) / sizeof(numeric_edge_cases[0]))], 
                numbers[(i + 1) % (sizeof(numeric_edge_cases) / sizeof(numeric_edge_cases[0]))]);
        
        // Check buffer space
        if (strlen(buffer) + strlen(temp) >= 8000) break;
        strcat(buffer, temp);
    }
    
    strcat(buffer, "END_DATA\n");
    *out_size = strlen(buffer);
    return buffer;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    // Test 1: Known edge cases with ReadReal-style parsing
    size_t edge_case_count = sizeof(numeric_edge_cases) / sizeof(numeric_edge_cases[0]);
    size_t it8_size;
    char* edge_case_it8 = create_it8_with_numbers(numeric_edge_cases, edge_case_count, &it8_size);
    
    if (edge_case_it8) {
        cmsHANDLE it8_handle = cmsIT8LoadFromMem(ctx, edge_case_it8, (cmsUInt32Number)it8_size);
        if (it8_handle) {
            // Read all the edge case values
            for (size_t i = 0; i < edge_case_count; i++) {
                cmsFloat64Number val1 = cmsIT8GetDataRowColDbl(it8_handle, (int)i, 1);
                cmsFloat64Number val2 = cmsIT8GetDataRowColDbl(it8_handle, (int)i, 2);
                
                // Check for problematic results
                if (isnan(val1) || isnan(val2)) {
                    // NaN detected - could indicate parsing issue
                }
                if (isinf(val1) || isinf(val2)) {
                    // Infinity detected - could indicate overflow
                }
                if (val1 == DBL_MAX || val1 == -DBL_MAX) {
                    // Hit float limits
                }
            }
            cmsIT8Free(it8_handle);
        }
        free(edge_case_it8);
    }
    
    // Test 2: Fuzz-generated numeric strings
    size_t offset = 0;
    char fuzz_numbers[64][32];
    size_t fuzz_count = 0;
    
    while (offset + 4 <= size && fuzz_count < 60) {
        uint32_t pattern = *(uint32_t*)(data + offset);
        offset += 4;
        
        // Generate various numeric patterns based on fuzz data
        switch (pattern % 10) {
            case 0: // Integer with random digits
                snprintf(fuzz_numbers[fuzz_count], 32, "%u", pattern);
                break;
            case 1: // Negative integer  
                snprintf(fuzz_numbers[fuzz_count], 32, "-%u", pattern);
                break;
            case 2: // Decimal number
                snprintf(fuzz_numbers[fuzz_count], 32, "%u.%u", 
                        pattern >> 16, pattern & 0xFFFF);
                break;
            case 3: // Scientific notation
                snprintf(fuzz_numbers[fuzz_count], 32, "%ue%d", 
                        (pattern >> 8) % 1000, (int)(pattern & 0xFF) - 128);
                break;
            case 4: // Very large number
                snprintf(fuzz_numbers[fuzz_count], 32, "1e%u", pattern % 400);
                break;
            case 5: // Very small number
                snprintf(fuzz_numbers[fuzz_count], 32, "1e-%u", pattern % 400);
                break;
            case 6: // Many decimal places
                snprintf(fuzz_numbers[fuzz_count], 32, "0.%08u", pattern);
                break;
            case 7: // Leading zeros
                snprintf(fuzz_numbers[fuzz_count], 32, "%08u", pattern % 10000);
                break;
            case 8: // Mixed format (potentially malformed)
                {
                    char temp[32];
                    snprintf(temp, 32, "%u", pattern);
                    int len = strlen(temp);
                    if (len > 2) {
                        temp[len/2] = '.'; // Insert decimal in middle
                        if (len > 4) temp[len-2] = 'e'; // Insert 'e' near end
                    }
                    strncpy(fuzz_numbers[fuzz_count], temp, 31);
                    fuzz_numbers[fuzz_count][31] = '\0';
                }
                break;
            case 9: // Raw bytes as ASCII (may be malformed)
                for (int i = 0; i < 8 && i < 31 && offset + i < size; i++) {
                    char c = data[offset + i];
                    if (c >= 32 && c <= 126) { // Printable ASCII
                        fuzz_numbers[fuzz_count][i] = c;
                    } else {
                        fuzz_numbers[fuzz_count][i] = '0' + (c % 10);
                    }
                }
                fuzz_numbers[fuzz_count][8] = '\0';
                break;
        }
        fuzz_count++;
    }
    
    // Test fuzz-generated numbers
    if (fuzz_count > 0) {
        const char* fuzz_ptrs[64];
        for (size_t i = 0; i < fuzz_count; i++) {
            fuzz_ptrs[i] = fuzz_numbers[i];
        }
        
        char* fuzz_it8 = create_it8_with_numbers(fuzz_ptrs, fuzz_count, &it8_size);
        if (fuzz_it8) {
            cmsHANDLE fuzz_handle = cmsIT8LoadFromMem(ctx, fuzz_it8, (cmsUInt32Number)it8_size);
            if (fuzz_handle) {
                for (size_t i = 0; i < fuzz_count; i++) {
                    cmsFloat64Number val = cmsIT8GetDataRowColDbl(fuzz_handle, (int)i, 1);
                    
                    // Additional validation
                    if (!isfinite(val)) {
                        // Non-finite value detected
                    }
                }
                cmsIT8Free(fuzz_handle);
            }
            free(fuzz_it8);
        }
    }
    
    // Test 3: Extreme precision and range testing
    char precision_buffer[4096];
    strcpy(precision_buffer,
        "IT8.7/2\n"
        "BEGIN_DATA_FORMAT\nVAL\nEND_DATA_FORMAT\n"
        "BEGIN_DATA\n");
    
    // Add numbers with extreme precision/range based on input data
    for (size_t i = 0; i + 8 <= size && i < 100; i += 8) {
        double raw_double;
        memcpy(&raw_double, data + i, sizeof(double));
        
        if (isfinite(raw_double) && fabs(raw_double) < 1e100) {
            char num_str[64];
            snprintf(num_str, sizeof(num_str), "%.15e\n", raw_double);
            
            if (strlen(precision_buffer) + strlen(num_str) < sizeof(precision_buffer) - 100) {
                strcat(precision_buffer, num_str);
            }
        }
    }
    strcat(precision_buffer, "END_DATA\n");
    
    cmsHANDLE precision_handle = cmsIT8LoadFromMem(ctx, precision_buffer, (cmsUInt32Number)strlen(precision_buffer));
    if (precision_handle) {
        int row_count = cmsIT8GetDataRowCol(precision_handle, 0, 0);
        for (int i = 0; i < row_count && i < 50; i++) {
            cmsFloat64Number parsed = cmsIT8GetDataRowColDbl(precision_handle, i, 0);
            
            // Verify parsing didn't introduce major errors
            if (isfinite(parsed)) {
                // Additional checks could be added here
            }
        }
        cmsIT8Free(precision_handle);
    }
    
    // Test 4: Overflow/underflow boundary testing  
    char boundary_test[] =
        "IT8.7/2\n"
        "BEGIN_DATA_FORMAT\nVAL\nEND_DATA_FORMAT\n"
        "BEGIN_DATA\n"
        "1.7976931348623157e+308\n"    // Just under DBL_MAX
        "1.7976931348623158e+308\n"    // Should overflow to infinity
        "2.2250738585072014e-308\n"    // Near DBL_MIN
        "1e-400\n"                     // Should underflow to zero
        "1e400\n"                      // Should overflow to infinity
        "-1e400\n"                     // Should overflow to -infinity
        "999999999999999999999999999999999999999999999999999999999999999999999999\n"
        "0.000000000000000000000000000000000000000000000000000000000000000001\n"
        "END_DATA\n";
    
    cmsHANDLE boundary_handle = cmsIT8LoadFromMem(ctx, boundary_test, sizeof(boundary_test) - 1);
    if (boundary_handle) {
        for (int i = 0; i < 8; i++) {
            cmsFloat64Number val = cmsIT8GetDataRowColDbl(boundary_handle, i, 0);
            
            // Check boundary behavior
            if (isinf(val)) {
                // Infinity result - expected for overflow cases
            } else if (val == 0.0) {
                // Zero result - expected for underflow cases  
            }
        }
        cmsIT8Free(boundary_handle);
    }
    
    // Test 5: Locale-independent parsing verification
    // ReadReal should not depend on locale settings
    char locale_test[] =
        "IT8.7/2\n"
        "BEGIN_DATA_FORMAT\nVAL\nEND_DATA_FORMAT\n"
        "BEGIN_DATA\n"
        "1.5\n"     // Decimal point (not comma)
        "1,5\n"     // Comma (should not be treated as decimal)
        "1.234.567\n"  // Multiple dots
        "1,234,567\n"  // Multiple commas
        "END_DATA\n";
    
    cmsHANDLE locale_handle = cmsIT8LoadFromMem(ctx, locale_test, sizeof(locale_test) - 1);
    if (locale_handle) {
        cmsFloat64Number dot_val = cmsIT8GetDataRowColDbl(locale_handle, 0, 0);      // Should be 1.5
        cmsFloat64Number comma_val = cmsIT8GetDataRowColDbl(locale_handle, 1, 0);    // Parsing behavior for comma
        cmsFloat64Number multi_dot = cmsIT8GetDataRowColDbl(locale_handle, 2, 0);    // Multiple dots
        cmsFloat64Number multi_comma = cmsIT8GetDataRowColDbl(locale_handle, 3, 0);  // Multiple commas
        
        cmsIT8Free(locale_handle);
    }
    
    cmsDeleteContext(ctx);
    return 0;
}