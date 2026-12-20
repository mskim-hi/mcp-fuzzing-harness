#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <lcms2.h>

// Test IT8 parsing which includes float parsing functionality
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16) return 0;
    
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    // Test 1: Direct IT8 parsing from memory (includes float parsing)
    cmsHANDLE it8_handle = cmsIT8LoadFromMem(ctx, (void*)data, (cmsUInt32Number)size);
    if (it8_handle) {
        // Try to read various data that might contain floats
        int nsamples = cmsIT8GetDataRowCol(it8_handle, 0, 0);
        if (nsamples > 0) {
            for (int i = 0; i < nsamples && i < 100; i++) {
                const char* patch = cmsIT8GetDataRowCol(it8_handle, i, 0);
                if (patch) {
                    // Try to get numeric data (triggers float parsing)
                    cmsFloat64Number val = cmsIT8GetDataRowColDbl(it8_handle, i, 0);
                }
            }
        }
        
        // Test property reading (may contain float values)
        const char* properties[] = {
            "SAMPLE_ID", "XYZ_X", "XYZ_Y", "XYZ_Z", "LAB_L", "LAB_A", "LAB_B",
            "SPECTRAL_NM", "SPECTRAL_DEC", "RGB_R", "RGB_G", "RGB_B"
        };
        
        for (int i = 0; i < sizeof(properties) / sizeof(properties[0]); i++) {
            const char* prop = cmsIT8GetProperty(it8_handle, properties[i]);
            if (prop) {
                // This may trigger float parsing internally
                cmsFloat64Number val = cmsIT8GetPropertyDbl(it8_handle, properties[i]);
            }
        }
        
        cmsIT8Free(it8_handle);
    }
    
    // Test 2: Create synthetic IT8 data with float parsing edge cases
    char* test_buffer = malloc(size + 1024);
    if (test_buffer) {
        // Create a basic IT8 header
        strcpy(test_buffer, "IT8.7/2\n\nBEGIN_DATA_FORMAT\n");
        strcat(test_buffer, "SAMPLE_ID XYZ_X XYZ_Y XYZ_Z\n");
        strcat(test_buffer, "END_DATA_FORMAT\n\nBEGIN_DATA\n");
        
        // Add float test cases based on fuzz data
        char line_buffer[256];
        size_t offset = 0;
        int line_count = 0;
        
        while (offset + 16 <= size && line_count < 50) {
            uint32_t float_bits = *(uint32_t*)(data + offset);
            uint32_t exp_bits = *(uint32_t*)(data + offset + 4);
            uint32_t mantissa_bits = *(uint32_t*)(data + offset + 8);
            uint32_t sign_bit = *(uint32_t*)(data + offset + 12);
            offset += 16;
            
            // Create various float representations
            float test_val;
            memcpy(&test_val, &float_bits, sizeof(float));
            
            // Generate different float formats
            switch (line_count % 10) {
                case 0: // Normal float
                    snprintf(line_buffer, sizeof(line_buffer), "P%d %.6f %.6f %.6f\n", 
                            line_count, test_val, test_val * 0.5, test_val * 0.25);
                    break;
                case 1: // Scientific notation
                    snprintf(line_buffer, sizeof(line_buffer), "P%d %e %e %e\n", 
                            line_count, test_val, test_val * 1e-10, test_val * 1e10);
                    break;
                case 2: // Very small numbers
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 1e-100 1e-200 1e-300\n", line_count);
                    break;
                case 3: // Very large numbers
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 1e100 1e200 1e300\n", line_count);
                    break;
                case 4: // Edge cases
                    snprintf(line_buffer, sizeof(line_buffer), "P%d inf -inf nan\n", line_count);
                    break;
                case 5: // Zero and negative zero
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 0.0 -0.0 0\n", line_count);
                    break;
                case 6: // Many decimal places
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 0.123456789012345 0.987654321098765 0.5\n", line_count);
                    break;
                case 7: // Integer-like floats
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 1.0 2.0 3.0\n", line_count);
                    break;
                case 8: // Malformed floats (should trigger parsing errors)
                    snprintf(line_buffer, sizeof(line_buffer), "P%d 1.2.3 .5. e10\n", line_count);
                    break;
                case 9: // Mixed format
                    snprintf(line_buffer, sizeof(line_buffer), "P%d %d %f %e\n", 
                            line_count, (int)(float_bits % 1000), (double)test_val, (double)test_val);
                    break;
            }
            
            // Check buffer space
            if (strlen(test_buffer) + strlen(line_buffer) < size + 1000) {
                strcat(test_buffer, line_buffer);
                line_count++;
            }
        }
        
        strcat(test_buffer, "END_DATA\n");
        
        // Parse the synthetic IT8 data
        cmsHANDLE synthetic_it8 = cmsIT8LoadFromMem(ctx, test_buffer, (cmsUInt32Number)strlen(test_buffer));
        if (synthetic_it8) {
            // Read back the float values to test parsing
            for (int i = 0; i < line_count; i++) {
                cmsFloat64Number x = cmsIT8GetDataRowColDbl(synthetic_it8, i, 1);
                cmsFloat64Number y = cmsIT8GetDataRowColDbl(synthetic_it8, i, 2);
                cmsFloat64Number z = cmsIT8GetDataRowColDbl(synthetic_it8, i, 3);
                
                // Check for invalid results
                if (isnan(x) || isnan(y) || isnan(z)) {
                    // NaN detected - could indicate parsing issue
                }
                if (isinf(x) || isinf(y) || isinf(z)) {
                    // Infinity detected
                }
            }
            
            cmsIT8Free(synthetic_it8);
        }
        
        free(test_buffer);
    }
    
    // Test 3: Edge cases in IT8 property parsing (float values)
    char property_test[512];
    snprintf(property_test, sizeof(property_test),
        "IT8.7/2\n"
        "DESCRIPTOR \"Test\"\n"
        "SAMPLE_BACKING \"white\"\n"
        "NUMBER_OF_FIELDS 3\n"
        "BEGIN_DATA_FORMAT\n"
        "SAMPLE_ID XYZ_X XYZ_Y\n"
        "END_DATA_FORMAT\n"
        "NUMBER_OF_SETS %d\n"
        "BEGIN_DATA\n", 
        (int)(size % 10) + 1);
    
    for (size_t i = 0; i < size && i < 10 && strlen(property_test) < 400; i++) {
        char sample_line[64];
        // Use fuzz data to create float values
        uint32_t val1 = ((uint32_t*)data)[i % (size / 4)];
        uint32_t val2 = ((uint32_t*)data)[(i + 1) % (size / 4)];
        
        float f1, f2;
        memcpy(&f1, &val1, sizeof(float));
        memcpy(&f2, &val2, sizeof(float));
        
        // Clamp to reasonable range to avoid issues
        if (isnan(f1) || isinf(f1) || f1 > 1e6 || f1 < -1e6) f1 = 0.0;
        if (isnan(f2) || isinf(f2) || f2 > 1e6 || f2 < -1e6) f2 = 0.0;
        
        snprintf(sample_line, sizeof(sample_line), "S%zu %.6f %.6f\n", i, f1, f2);
        strcat(property_test, sample_line);
    }
    strcat(property_test, "END_DATA\n");
    
    cmsHANDLE prop_it8 = cmsIT8LoadFromMem(ctx, property_test, (cmsUInt32Number)strlen(property_test));
    if (prop_it8) {
        // Test reading the parsed float values
        int row_count = cmsIT8GetDataRowCol(prop_it8, 0, 0);
        for (int i = 0; i < row_count && i < 10; i++) {
            cmsFloat64Number x = cmsIT8GetDataRowColDbl(prop_it8, i, 1);
            cmsFloat64Number y = cmsIT8GetDataRowColDbl(prop_it8, i, 2);
        }
        
        cmsIT8Free(prop_it8);
    }
    
    // Test 4: Stress test with malformed float strings
    if (size >= 64) {
        char malformed_test[1024];
        strcpy(malformed_test, 
            "IT8.7/2\n"
            "BEGIN_DATA_FORMAT\nVAL\nEND_DATA_FORMAT\n"
            "BEGIN_DATA\n");
        
        // Add malformed float entries
        const char* malformed_floats[] = {
            "1.2.3.4", "..5", "1e", "1e+", "1e-", "1e++5", "1e--5",
            "inf.0", "nan.5", "..", "1.", ".1.", "1.e", ".e5",
            "1e999999", "1e-999999", "+++1.0", "---2.0"
        };
        
        for (int i = 0; i < sizeof(malformed_floats) / sizeof(malformed_floats[0]); i++) {
            strcat(malformed_test, malformed_floats[i]);
            strcat(malformed_test, "\n");
        }
        
        strcat(malformed_test, "END_DATA\n");
        
        cmsHANDLE malformed_it8 = cmsIT8LoadFromMem(ctx, malformed_test, (cmsUInt32Number)strlen(malformed_test));
        if (malformed_it8) {
            // Try to read the malformed values
            for (int i = 0; i < 10; i++) {
                cmsFloat64Number val = cmsIT8GetDataRowColDbl(malformed_it8, i, 0);
            }
            cmsIT8Free(malformed_it8);
        }
    }
    
    cmsDeleteContext(ctx);
    return 0;
}