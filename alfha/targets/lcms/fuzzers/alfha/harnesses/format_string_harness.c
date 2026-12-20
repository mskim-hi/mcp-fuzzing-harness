#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test _cmsIOPrintf for format string vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Create IT8 data that exercises formatted I/O internally
    char temp_filename[] = "/tmp/lcms_format_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd != -1) {
        FILE* fp = fdopen(fd, "w");
        if (fp) {
            // Create IT8 content that will exercise _cmsIOPrintf during parsing
            
            fprintf(fp, "IT8.7/2\n");
            fprintf(fp, "# Test file for format string testing\n");
            
            // Write properties with various format patterns
            if (size >= 20) {
                // Test with string that might contain format specifiers
                fprintf(fp, "DESCRIPTOR \"");
                for (size_t i = 0; i < 20 && i < size; i++) {
                    char c = data[i];
                    // Include potentially problematic characters
                    if (c == '"') {
                        fprintf(fp, "\\\"");
                    } else if (c == '\\') {
                        fprintf(fp, "\\\\");
                    } else if (c == '%') {
                        fprintf(fp, "%%%%"); // Escaped percent
                    } else if (c >= 32 && c <= 126) {
                        fprintf(fp, "%c", c);
                    } else {
                        fprintf(fp, "\\x%02x", (unsigned char)c);
                    }
                }
                fprintf(fp, "\"\n");
            }
            
            // Test with various numeric formats
            if (size >= 32) {
                uint32_t intValue = (data[20] << 24) | (data[21] << 16) | (data[22] << 8) | data[23];
                fprintf(fp, "NUMBER_OF_FIELDS %u\n", intValue % 1000);
                
                double floatValue = (double)(data[24] + data[25]) / 255.0;
                fprintf(fp, "WEIGHTING_FUNCTION %.6f\n", floatValue);
                
                // Test with extreme numeric values
                fprintf(fp, "EXTREME_INT %d\n", (int32_t)intValue);
                fprintf(fp, "EXTREME_FLOAT %.15e\n", floatValue * 1e10);
            }
            
            // Test manufacturer and model fields
            if (size >= 50) {
                fprintf(fp, "MANUFACTURER \"");
                for (size_t i = 32; i < 42 && i < size; i++) {
                    char c = data[i];
                    if (c >= 'A' && c <= 'Z') {
                        fprintf(fp, "%c", c);
                    } else if (c >= 'a' && c <= 'z') {
                        fprintf(fp, "%c", c);
                    } else if (c >= '0' && c <= '9') {
                        fprintf(fp, "%c", c);
                    } else {
                        fprintf(fp, "_");
                    }
                }
                fprintf(fp, "\"\n");
                
                fprintf(fp, "MODEL \"");
                for (size_t i = 42; i < 52 && i < size; i++) {
                    char c = data[i];
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || 
                        (c >= '0' && c <= '9') || c == ' ' || c == '-') {
                        fprintf(fp, "%c", c);
                    } else {
                        fprintf(fp, "X");
                    }
                }
                fprintf(fp, "\"\n");
            }
            
            // Data format section
            fprintf(fp, "BEGIN_DATA_FORMAT\n");
            fprintf(fp, "SAMPLE_ID\tRGB_R\tRGB_G\tRGB_B\tXYZ_X\tXYZ_Y\tXYZ_Z\n");
            
            // Test with field names containing format-like patterns
            if (size >= 60) {
                for (int i = 0; i < 5 && 52 + i < size; i++) {
                    fprintf(fp, "\t");
                    // Create field name that might trigger format string issues
                    char fieldName[16];
                    snprintf(fieldName, sizeof(fieldName), "FLD_%c%02X", 
                             (data[52 + i] % 26) + 'A', data[52 + i]);
                    fprintf(fp, "%s", fieldName);
                }
                fprintf(fp, "\n");
            }
            
            fprintf(fp, "END_DATA_FORMAT\n");
            
            fprintf(fp, "BEGIN_DATA\n");
            
            // Test data rows with various numeric formats
            int numRows = (data[0] % 20) + 1;
            for (int row = 0; row < numRows && row * 7 + 7 <= size; row++) {
                fprintf(fp, "%d", row + 1);
                
                // RGB values
                for (int col = 0; col < 3; col++) {
                    fprintf(fp, "\t%d", data[row * 7 + col] % 256);
                }
                
                // XYZ values with various precisions
                for (int col = 3; col < 6; col++) {
                    double val = data[row * 7 + col] / 255.0;
                    switch (col % 4) {
                        case 0:
                            fprintf(fp, "\t%.2f", val);
                            break;
                        case 1:
                            fprintf(fp, "\t%.6f", val);
                            break;
                        case 2:
                            fprintf(fp, "\t%e", val);
                            break;
                        case 3:
                            fprintf(fp, "\t%g", val);
                            break;
                    }
                }
                
                // Additional fuzzed values
                if (size >= 60) {
                    for (int i = 0; i < 5 && row * 7 + 6 + i < size; i++) {
                        uint8_t val = data[row * 7 + 6 + i];
                        if (val < 64) {
                            fprintf(fp, "\t%d", val);
                        } else if (val < 128) {
                            fprintf(fp, "\t%.4f", val / 255.0);
                        } else if (val < 192) {
                            fprintf(fp, "\t%e", val / 255.0);
                        } else {
                            fprintf(fp, "\t%g", val / 1000.0);
                        }
                    }
                }
                
                fprintf(fp, "\n");
            }
            
            fprintf(fp, "END_DATA\n");
            
            fclose(fp);
            
            // Now try to parse the IT8 file (exercises _cmsIOPrintf)
            cmsHANDLE hIT8 = cmsIT8LoadFromFile(NULL, temp_filename);
            if (hIT8) {
                // Operations that trigger formatted I/O
                
                // Get properties (may involve format string operations)
                const char** propNames = cmsIT8GetPropertyNames(hIT8);
                if (propNames) {
                    for (int i = 0; propNames[i] != NULL && i < 50; i++) {
                        const char* propValue = cmsIT8GetProperty(hIT8, propNames[i]);
                    }
                }
                
                // Get table data (may involve format conversions)
                cmsIT8SetSheetIndex(hIT8, 0);
                for (int row = 1; row <= numRows && row <= 20; row++) {
                    char rowStr[16];
                    snprintf(rowStr, sizeof(rowStr), "%d", row);
                    
                    const char* sampleId = cmsIT8GetData(hIT8, "SAMPLE_ID", rowStr);
                    const char* rgbR = cmsIT8GetData(hIT8, "RGB_R", rowStr);
                    const char* rgbG = cmsIT8GetData(hIT8, "RGB_G", rowStr);
                    const char* xyzX = cmsIT8GetData(hIT8, "XYZ_X", rowStr);
                    
                    // Try to get fuzzed field names
                    for (int i = 0; i < 5 && 52 + i < size; i++) {
                        char fieldName[16];
                        snprintf(fieldName, sizeof(fieldName), "FLD_%c%02X", 
                                 (data[52 + i] % 26) + 'A', data[52 + i]);
                        const char* fieldData = cmsIT8GetData(hIT8, fieldName, rowStr);
                    }
                }
                
                cmsIT8Free(hIT8);
            }
        } else {
            close(fd);
        }
        
        unlink(temp_filename);
    }

    // Test 2: Test IT8 data with potential format string exploits
    if (size >= 64) {
        char temp_filename2[] = "/tmp/lcms_exploit_XXXXXX";
        int fd2 = mkstemp(temp_filename2);
        if (fd2 != -1) {
            FILE* fp2 = fdopen(fd2, "w");
            if (fp2) {
                fprintf(fp2, "IT8.7/2\n");
                
                // Test properties with format string patterns
                const char* formatPatterns[] = {
                    "%%s%%s%%s%%s", "%n%n%n%n", "%x%x%x%x", 
                    "%p%p%p%p", "%d%d%d%d", "%f%f%f%f",
                    "%100000s", "%*s", "%.*s", "%.100000f"
                };
                
                for (int i = 0; i < 10; i++) {
                    fprintf(fp2, "FORMAT_TEST_%d \"%s\"\n", i, formatPatterns[i % 10]);
                }
                
                // Test with long format strings
                fprintf(fp2, "LONG_FORMAT \"");
                for (int i = 0; i < 200; i++) {
                    fprintf(fp2, "%%s");
                }
                fprintf(fp2, "\"\n");
                
                // Test with null bytes and control characters
                fprintf(fp2, "NULL_TEST \"test\\x00data\"\n");
                fprintf(fp2, "CTRL_TEST \"\\x01\\x02\\x03\\x04\"\n");
                
                // Data section with format patterns
                fprintf(fp2, "BEGIN_DATA_FORMAT\n");
                fprintf(fp2, "SAMPLE_ID\tFORMAT_%%s\tFORMAT_%%d\tFORMAT_%%x\n");
                fprintf(fp2, "END_DATA_FORMAT\n");
                
                fprintf(fp2, "BEGIN_DATA\n");
                for (int i = 1; i <= 5; i++) {
                    fprintf(fp2, "%d\t%%s%%s\t%%d%%d\t%%x%%x\n", i);
                }
                fprintf(fp2, "END_DATA\n");
                
                fclose(fp2);
                
                // Try to parse the malicious IT8 file
                cmsHANDLE hMaliciousIT8 = cmsIT8LoadFromFile(NULL, temp_filename2);
                if (hMaliciousIT8) {
                    // Try to access the malicious properties
                    const char** props = cmsIT8GetPropertyNames(hMaliciousIT8);
                    if (props) {
                        for (int i = 0; props[i] != NULL && i < 20; i++) {
                            const char* val = cmsIT8GetProperty(hMaliciousIT8, props[i]);
                        }
                    }
                    
                    // Try to access malicious data
                    cmsIT8SetSheetIndex(hMaliciousIT8, 0);
                    for (int row = 1; row <= 5; row++) {
                        char rowStr[16];
                        snprintf(rowStr, sizeof(rowStr), "%d", row);
                        
                        const char* data1 = cmsIT8GetData(hMaliciousIT8, "FORMAT_%s", rowStr);
                        const char* data2 = cmsIT8GetData(hMaliciousIT8, "FORMAT_%d", rowStr);
                        const char* data3 = cmsIT8GetData(hMaliciousIT8, "FORMAT_%x", rowStr);
                    }
                    
                    cmsIT8Free(hMaliciousIT8);
                }
            } else {
                close(fd2);
            }
            
            unlink(temp_filename2);
        }
    }

    // Test 3: Test IT8 creation and manipulation that exercises printf functions
    if (size >= 32) {
        cmsHANDLE hCreatedIT8 = cmsIT8Alloc(NULL);
        if (hCreatedIT8) {
            // Set properties with fuzz data (may trigger format string operations)
            for (int i = 0; i < 10 && i * 3 + 3 <= size; i++) {
                char propName[32];
                char propValue[64];
                
                snprintf(propName, sizeof(propName), "PROP_%d", i);
                
                // Create property value with potential format string issues
                if (data[i * 3] < 64) {
                    // String value with format patterns
                    snprintf(propValue, sizeof(propValue), "Value_%d_%%s", data[i * 3]);
                } else if (data[i * 3] < 128) {
                    // Numeric value
                    snprintf(propValue, sizeof(propValue), "%d", 
                             (data[i * 3 + 1] << 8) | data[i * 3 + 2]);
                } else if (data[i * 3] < 192) {
                    // Float value
                    snprintf(propValue, sizeof(propValue), "%.6f", 
                             data[i * 3 + 1] / 255.0);
                } else {
                    // String with special characters
                    snprintf(propValue, sizeof(propValue), "Test\\x%02X\\x%02X", 
                             data[i * 3 + 1], data[i * 3 + 2]);
                }
                
                cmsIT8SetProperty(hCreatedIT8, propName, propValue);
            }
            
            // Create data format
            cmsIT8SetDataFormat(hCreatedIT8, 0, "SAMPLE_ID");
            cmsIT8SetDataFormat(hCreatedIT8, 1, "RGB_R");
            cmsIT8SetDataFormat(hCreatedIT8, 2, "RGB_G");
            cmsIT8SetDataFormat(hCreatedIT8, 3, "RGB_B");
            
            // Add data rows with various formats
            for (int row = 0; row < 10 && row * 4 + 4 <= size; row++) {
                char rowStr[16];
                snprintf(rowStr, sizeof(rowStr), "%d", row + 1);
                
                cmsIT8SetData(hCreatedIT8, "SAMPLE_ID", rowStr, rowStr);
                
                // RGB values with different format patterns
                char rgbValue[32];
                snprintf(rgbValue, sizeof(rgbValue), "%d", data[row * 4] % 256);
                cmsIT8SetData(hCreatedIT8, "RGB_R", rowStr, rgbValue);
                
                snprintf(rgbValue, sizeof(rgbValue), "%.2f", data[row * 4 + 1] / 255.0);
                cmsIT8SetData(hCreatedIT8, "RGB_G", rowStr, rgbValue);
                
                snprintf(rgbValue, sizeof(rgbValue), "%e", data[row * 4 + 2] / 255.0);
                cmsIT8SetData(hCreatedIT8, "RGB_B", rowStr, rgbValue);
            }
            
            // Test saving to file (exercises format string operations)
            char temp_save[] = "/tmp/lcms_save_XXXXXX";
            int fdSave = mkstemp(temp_save);
            if (fdSave != -1) {
                close(fdSave);
                
                cmsBool saveResult = cmsIT8SaveToFile(hCreatedIT8, temp_save);
                if (saveResult) {
                    // Try to reload the saved file
                    cmsHANDLE hReloaded = cmsIT8LoadFromFile(NULL, temp_save);
                    if (hReloaded) {
                        // Verify properties
                        for (int i = 0; i < 10; i++) {
                            char propName[32];
                            snprintf(propName, sizeof(propName), "PROP_%d", i);
                            const char* reloadedValue = cmsIT8GetProperty(hReloaded, propName);
                        }
                        
                        // Verify data
                        for (int row = 1; row <= 10; row++) {
                            char rowStr[16];
                            snprintf(rowStr, sizeof(rowStr), "%d", row);
                            
                            const char* sampleId = cmsIT8GetData(hReloaded, "SAMPLE_ID", rowStr);
                            const char* rgbR = cmsIT8GetData(hReloaded, "RGB_R", rowStr);
                            const char* rgbG = cmsIT8GetData(hReloaded, "RGB_G", rowStr);
                            const char* rgbB = cmsIT8GetData(hReloaded, "RGB_B", rowStr);
                        }
                        
                        cmsIT8Free(hReloaded);
                    }
                }
                
                unlink(temp_save);
            }
            
            cmsIT8Free(hCreatedIT8);
        }
    }

    // Test 4: Test with extremely long strings that might overflow printf buffers
    if (size >= 100) {
        char temp_long[] = "/tmp/lcms_long_XXXXXX";
        int fdLong = mkstemp(temp_long);
        if (fdLong != -1) {
            FILE* fpLong = fdopen(fdLong, "w");
            if (fpLong) {
                fprintf(fpLong, "IT8.7/2\n");
                
                // Very long property value
                fprintf(fpLong, "LONG_PROP \"");
                for (int i = 0; i < 5000; i++) {
                    char c = 'A' + (data[i % size] % 26);
                    if (c == '"' || c == '\\') {
                        fputc('_', fpLong);
                    } else {
                        fputc(c, fpLong);
                    }
                }
                fprintf(fpLong, "\"\n");
                
                // Very long field name
                fprintf(fpLong, "BEGIN_DATA_FORMAT\n");
                fprintf(fpLong, "SAMPLE_ID\t");
                for (int i = 0; i < 500; i++) {
                    fputc('A' + (i % 26), fpLong);
                }
                fprintf(fpLong, "\n");
                fprintf(fpLong, "END_DATA_FORMAT\n");
                
                fprintf(fpLong, "BEGIN_DATA\n");
                fprintf(fpLong, "1\ttest_data\n");
                fprintf(fpLong, "END_DATA\n");
                
                fclose(fpLong);
                
                // Try to parse the file with very long strings
                cmsHANDLE hLongIT8 = cmsIT8LoadFromFile(NULL, temp_long);
                if (hLongIT8) {
                    const char* longProp = cmsIT8GetProperty(hLongIT8, "LONG_PROP");
                    
                    // Try to access data with very long field name
                    char longFieldName[501];
                    for (int i = 0; i < 500; i++) {
                        longFieldName[i] = 'A' + (i % 26);
                    }
                    longFieldName[500] = '\0';
                    
                    const char* longData = cmsIT8GetData(hLongIT8, longFieldName, "1");
                    
                    cmsIT8Free(hLongIT8);
                }
            } else {
                close(fdLong);
            }
            
            unlink(temp_long);
        }
    }

    // Test 5: Test Unicode and international characters that might affect formatting
    if (size >= 50) {
        char temp_unicode[] = "/tmp/lcms_unicode_XXXXXX";
        int fdUnicode = mkstemp(temp_unicode);
        if (fdUnicode != -1) {
            FILE* fpUnicode = fdopen(fdUnicode, "w");
            if (fpUnicode) {
                fprintf(fpUnicode, "IT8.7/2\n");
                
                // Test with various character encodings
                fprintf(fpUnicode, "UNICODE_TEST \"");
                for (size_t i = 0; i < 30 && i < size; i++) {
                    unsigned char c = data[i];
                    if (c < 32) {
                        fprintf(fpUnicode, "\\x%02x", c);
                    } else if (c < 127) {
                        if (c == '"' || c == '\\') {
                            fprintf(fpUnicode, "\\%c", c);
                        } else {
                            fprintf(fpUnicode, "%c", c);
                        }
                    } else {
                        // High-bit characters
                        fprintf(fpUnicode, "\\x%02x", c);
                    }
                }
                fprintf(fpUnicode, "\"\n");
                
                // Test with international number formats
                if (size >= 40) {
                    double internationalFloat = (data[30] * 256 + data[31]) / 65535.0;
                    fprintf(fpUnicode, "INTERNATIONAL_FLOAT %.10f\n", internationalFloat);
                    
                    int32_t internationalInt = (data[32] << 24) | (data[33] << 16) | (data[34] << 8) | data[35];
                    fprintf(fpUnicode, "INTERNATIONAL_INT %d\n", internationalInt);
                }
                
                fprintf(fpUnicode, "BEGIN_DATA_FORMAT\n");
                fprintf(fpUnicode, "SAMPLE_ID\tUNICODE_FIELD\n");
                fprintf(fpUnicode, "END_DATA_FORMAT\n");
                
                fprintf(fpUnicode, "BEGIN_DATA\n");
                fprintf(fpUnicode, "1\t");
                for (size_t i = 36; i < 46 && i < size; i++) {
                    unsigned char c = data[i];
                    if (c >= 32 && c <= 126 && c != '"' && c != '\\') {
                        fprintf(fpUnicode, "%c", c);
                    } else {
                        fprintf(fpUnicode, "_");
                    }
                }
                fprintf(fpUnicode, "\n");
                fprintf(fpUnicode, "END_DATA\n");
                
                fclose(fpUnicode);
                
                // Parse Unicode test file
                cmsHANDLE hUnicodeIT8 = cmsIT8LoadFromFile(NULL, temp_unicode);
                if (hUnicodeIT8) {
                    const char* unicodeTest = cmsIT8GetProperty(hUnicodeIT8, "UNICODE_TEST");
                    const char* internationalFloat = cmsIT8GetProperty(hUnicodeIT8, "INTERNATIONAL_FLOAT");
                    const char* internationalInt = cmsIT8GetProperty(hUnicodeIT8, "INTERNATIONAL_INT");
                    
                    const char* unicodeData = cmsIT8GetData(hUnicodeIT8, "UNICODE_FIELD", "1");
                    
                    cmsIT8Free(hUnicodeIT8);
                }
            } else {
                close(fdUnicode);
            }
            
            unlink(temp_unicode);
        }
    }

    return 0;
}