#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "lcms2.h"

// Test CGATS/IT8 float parsing functions for numeric conversion vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 10) {
        return 0; // Need minimum size for meaningful IT8 data
    }

    // Test 1: Direct IT8 parsing through public API
    cmsHANDLE hIT8 = cmsIT8LoadFromMem(NULL, data, (cmsUInt32Number)size);
    if (hIT8) {
        // Test various IT8 data access patterns
        int sheet_count = cmsIT8SheetCount(hIT8);
        for (int sheet = 0; sheet < sheet_count && sheet < 5; sheet++) {
            cmsIT8SetSheetType(hIT8, sheet, "CTI3");
            
            // Test table dimensions
            int nSamples = cmsIT8GetDataRowCol(hIT8, -1, -1);
            int nPatches = cmsIT8GetDataRowCol(hIT8, -1, -2);
            
            if (nSamples > 0 && nPatches > 0) {
                // Limit iterations to prevent timeouts
                int maxSamples = (nSamples < 50) ? nSamples : 50;
                int maxPatches = (nPatches < 50) ? nPatches : 50;
                
                // Test data reading with potential float parsing
                for (int i = 0; i < maxPatches; i++) {
                    for (int j = 0; j < maxSamples; j++) {
                        const char* data_str = cmsIT8GetData(hIT8, i, j);
                        if (data_str) {
                            // Trigger float parsing through data access
                            cmsFloat64Number val = cmsIT8GetDataDbl(hIT8, i, j);
                            (void)val; // Suppress unused variable warning
                        }
                    }
                }
            }
            
            // Test property access (may involve float parsing)
            const char* props[] = {
                "WHITE_POINT", "LUMINANCE", "MEASUREMENT_GEOMETRY",
                "FILTER", "ILLUMINANT", "OBSERVER"
            };
            
            for (size_t p = 0; p < sizeof(props)/sizeof(props[0]); p++) {
                const char* prop_val = cmsIT8GetProperty(hIT8, props[p]);
                if (prop_val) {
                    // Test property float conversion
                    cmsFloat64Number prop_dbl = cmsIT8GetPropertyDbl(hIT8, props[p]);
                    (void)prop_dbl;
                }
            }
            
            // Test comment parsing (may contain float values)
            const char* comment = cmsIT8GetComment(hIT8);
            if (comment) {
                // Process comment for potential float parsing
                size_t comment_len = strlen(comment);
                if (comment_len > 0 && comment_len < 1024) {
                    // Comments might contain float values
                    for (size_t c = 0; c < comment_len - 1; c++) {
                        if (isdigit(comment[c]) || comment[c] == '.' || comment[c] == '-') {
                            // Found potential numeric data in comment
                            break;
                        }
                    }
                }
            }
        }
        
        cmsIT8Free(hIT8);
    }

    // Test 2: Create synthetic IT8 data to trigger specific parsing paths
    if (size >= 64) {
        char synthetic_it8[2048];
        int offset = 0;
        
        // Create IT8 header
        offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
            "IT8.7/2\n"
            "ORIGINATOR \"Harness\"\n"
            "NUMBER_OF_FIELDS 3\n"
            "NUMBER_OF_SETS 5\n"
            "\n"
            "BEGIN_DATA_FORMAT\n"
            "RGB_R RGB_G RGB_B\n"
            "END_DATA_FORMAT\n"
            "\n"
            "BEGIN_DATA\n");
        
        // Add data rows with float values derived from fuzzer input
        for (int row = 0; row < 5 && offset < (int)sizeof(synthetic_it8) - 100; row++) {
            // Create float strings from fuzzer data with various formats
            int data_idx = (row * 12) % size;
            
            // Test various float formats that might trigger parsing issues
            double val1 = ((double)(data[data_idx % size]) / 255.0);
            double val2 = ((double)(data[(data_idx + 1) % size]) / 255.0);  
            double val3 = ((double)(data[(data_idx + 2) % size]) / 255.0);
            
            // Create potentially problematic float representations
            if (row == 0) {
                // Normal float format
                offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
                    "%.6f %.6f %.6f\n", val1, val2, val3);
            } else if (row == 1) {
                // Scientific notation
                offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
                    "%.3e %.3e %.3e\n", val1 * 1000, val2 * 1000, val3 * 1000);
            } else if (row == 2) {
                // Very small numbers
                offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
                    "%.12f %.12f %.12f\n", val1 / 1000000, val2 / 1000000, val3 / 1000000);
            } else if (row == 3) {
                // Large numbers
                offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
                    "%.2f %.2f %.2f\n", val1 * 10000, val2 * 10000, val3 * 10000);
            } else {
                // Mixed format with potential edge cases
                char special_float[32];
                uint32_t raw_bits = *(uint32_t*)(data + (data_idx % (size - 4)));
                
                // Create float string from raw bits (might create special values)
                float special_val = *(float*)&raw_bits;
                
                if (isfinite(special_val) && special_val > -1e6 && special_val < 1e6) {
                    snprintf(special_float, sizeof(special_float), "%.6f", special_val);
                } else {
                    snprintf(special_float, sizeof(special_float), "0.5");
                }
                
                offset += snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset,
                    "%s %.6f %.6f\n", special_float, val2, val3);
            }
        }
        
        // Close IT8 data
        if (offset < (int)sizeof(synthetic_it8) - 20) {
            snprintf(synthetic_it8 + offset, sizeof(synthetic_it8) - offset, "END_DATA\n");
        }
        
        // Parse the synthetic IT8
        cmsHANDLE hSyntheticIT8 = cmsIT8LoadFromMem(NULL, synthetic_it8, strlen(synthetic_it8));
        if (hSyntheticIT8) {
            // Test reading the float values we just created
            for (int row = 0; row < 5; row++) {
                for (int col = 0; col < 3; col++) {
                    const char* data_str = cmsIT8GetData(hSyntheticIT8, row, col);
                    if (data_str) {
                        cmsFloat64Number val = cmsIT8GetDataDbl(hSyntheticIT8, row, col);
                        (void)val;
                    }
                }
            }
            cmsIT8Free(hSyntheticIT8);
        }
    }

    // Test 3: Edge case float strings
    if (size >= 32) {
        char edge_case_it8[1024];
        const char* float_edge_cases[] = {
            "1.7976931348623157e+308",  // Near double max
            "2.2250738585072014e-308",  // Near double min
            "0.000000000000001",        // Very small
            "999999999999999",          // Large integer
            "1.0000000000000001",       // Precision edge case
            "-0.0",                     // Negative zero
            "1e-100",                   // Small scientific
            "1e100",                    // Large scientific
            ".5",                       // Leading decimal point
            "5.",                       // Trailing decimal point
            "1.23456789012345678901234567890", // Long precision
        };
        
        for (size_t edge = 0; edge < sizeof(float_edge_cases)/sizeof(float_edge_cases[0]) && edge < 5; edge++) {
            snprintf(edge_case_it8, sizeof(edge_case_it8),
                "IT8.7/2\n"
                "NUMBER_OF_FIELDS 1\n"
                "NUMBER_OF_SETS 1\n"
                "BEGIN_DATA_FORMAT\nVALUE\nEND_DATA_FORMAT\n"
                "BEGIN_DATA\n%s\nEND_DATA\n",
                float_edge_cases[edge]);
            
            cmsHANDLE hEdgeIT8 = cmsIT8LoadFromMem(NULL, edge_case_it8, strlen(edge_case_it8));
            if (hEdgeIT8) {
                const char* edge_data = cmsIT8GetData(hEdgeIT8, 0, 0);
                if (edge_data) {
                    cmsFloat64Number edge_val = cmsIT8GetDataDbl(hEdgeIT8, 0, 0);
                    (void)edge_val;
                }
                cmsIT8Free(hEdgeIT8);
            }
        }
    }

    // Test 4: Malformed float strings from fuzzer input
    if (size >= 16) {
        char malformed_it8[1024];
        char float_from_fuzz[64];
        
        // Create potentially malformed float string from fuzzer data
        int float_len = 0;
        for (size_t i = 0; i < size && i < 30 && float_len < 60; i++) {
            char c = data[i];
            
            // Allow digits, decimal point, minus, plus, 'e', 'E'
            if (isdigit(c) || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E') {
                float_from_fuzz[float_len++] = c;
            }
        }
        
        if (float_len > 0) {
            float_from_fuzz[float_len] = '\0';
            
            snprintf(malformed_it8, sizeof(malformed_it8),
                "IT8.7/2\n"
                "NUMBER_OF_FIELDS 1\n"
                "NUMBER_OF_SETS 1\n"
                "BEGIN_DATA_FORMAT\nVALUE\nEND_DATA_FORMAT\n"
                "BEGIN_DATA\n%s\nEND_DATA\n",
                float_from_fuzz);
            
            cmsHANDLE hMalformedIT8 = cmsIT8LoadFromMem(NULL, malformed_it8, strlen(malformed_it8));
            if (hMalformedIT8) {
                const char* malformed_data = cmsIT8GetData(hMalformedIT8, 0, 0);
                if (malformed_data) {
                    cmsFloat64Number malformed_val = cmsIT8GetDataDbl(hMalformedIT8, 0, 0);
                    (void)malformed_val;
                }
                cmsIT8Free(hMalformedIT8);
            }
        }
    }

    // Test 5: Property float parsing
    if (size >= 8) {
        char prop_it8[512];
        
        // Create IT8 with properties containing float values
        double prop_val = ((double)data[0] + (double)data[1] * 256.0) / 65535.0;
        
        snprintf(prop_it8, sizeof(prop_it8),
            "IT8.7/2\n"
            "LUMINANCE_XYZ_CDM2 \"%.6f %.6f %.6f\"\n"
            "WHITE_POINT_XYZ \"%.8f %.8f %.8f\"\n"
            "NUMBER_OF_FIELDS 1\n"
            "NUMBER_OF_SETS 1\n"
            "BEGIN_DATA_FORMAT\nVALUE\nEND_DATA_FORMAT\n"
            "BEGIN_DATA\n1.0\nEND_DATA\n",
            prop_val * 100, prop_val * 100, prop_val * 100,
            prop_val, prop_val, prop_val);
        
        cmsHANDLE hPropIT8 = cmsIT8LoadFromMem(NULL, prop_it8, strlen(prop_it8));
        if (hPropIT8) {
            // Test property float parsing
            cmsFloat64Number lum_val = cmsIT8GetPropertyDbl(hPropIT8, "LUMINANCE_XYZ_CDM2");
            cmsFloat64Number wp_val = cmsIT8GetPropertyDbl(hPropIT8, "WHITE_POINT_XYZ");
            (void)lum_val;
            (void)wp_val;
            
            cmsIT8Free(hPropIT8);
        }
    }

    return 0;
}