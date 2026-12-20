#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test ReadSymbol and IT8 parsing for symbol parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic IT8 file parsing that exercises ReadSymbol internally
    char temp_filename[] = "/tmp/lcms_it8_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd != -1) {
        // Write fuzz data as IT8 file
        write(fd, data, size);
        close(fd);
        
        // Try to parse as IT8 file (exercises ReadSymbol)
        cmsHANDLE hIT8 = cmsIT8LoadFromFile(NULL, temp_filename);
        if (hIT8) {
            // Reading various IT8 components triggers ReadSymbol calls
            
            // Get sheet names
            int sheetCount = cmsIT8GetSheetCount(hIT8);
            for (int i = 0; i < sheetCount && i < 10; i++) {
                const char* sheetName = cmsIT8GetSheetName(hIT8, i);
            }
            
            // Get table information  
            if (sheetCount > 0) {
                cmsIT8SetSheetIndex(hIT8, 0);
                
                // Get property names (exercises symbol parsing)
                const char** propNames = cmsIT8GetPropertyNames(hIT8);
                if (propNames) {
                    for (int i = 0; propNames[i] != NULL && i < 20; i++) {
                        const char* propValue = cmsIT8GetProperty(hIT8, propNames[i]);
                    }
                }
                
                // Get data format information
                int colCount = cmsIT8GetDataFormat(hIT8, "SAMPLE_ID");
                
                // Get table data (exercises more symbol parsing)
                int tableRowCount = cmsIT8GetDataRowCol(hIT8, "SAMPLE_ID", "1");
                for (int row = 0; row < tableRowCount && row < 50; row++) {
                    char rowStr[32];
                    snprintf(rowStr, sizeof(rowStr), "%d", row + 1);
                    
                    const char* sampleData = cmsIT8GetData(hIT8, "SAMPLE_ID", rowStr);
                    const char* rgbData = cmsIT8GetData(hIT8, "RGB_R", rowStr);
                    const char* xyzData = cmsIT8GetData(hIT8, "XYZ_X", rowStr);
                    const char* labData = cmsIT8GetData(hIT8, "LAB_L", rowStr);
                }
            }
            
            cmsIT8Free(hIT8);
        }
        
        unlink(temp_filename);
    }

    // Test 2: Create synthetic IT8 data with various symbol patterns
    if (size >= 128) {
        char temp_filename2[] = "/tmp/lcms_it8_syn_XXXXXX";
        int fd2 = mkstemp(temp_filename2);
        if (fd2 != -1) {
            FILE* fp = fdopen(fd2, "w");
            if (fp) {
                // Create IT8 header with various symbol types
                fprintf(fp, "IT8.7/2\n");
                fprintf(fp, "# Created from fuzz data\n");
                
                // Extract symbol patterns from fuzz data
                size_t offset = 0;
                
                // Test various identifier patterns
                fprintf(fp, "DESCRIPTOR \"%.*s\"\n", (int)(size > 64 ? 64 : size), data);
                offset += 64;
                
                // Test symbols with special characters
                if (offset + 32 < size) {
                    fprintf(fp, "MANUFACTURER \"");
                    for (size_t i = 0; i < 32 && offset + i < size; i++) {
                        char c = data[offset + i];
                        // Include problematic characters that might break parsing
                        if (c == '"') fprintf(fp, "\\\"");
                        else if (c == '\\') fprintf(fp, "\\\\");
                        else if (c == '\n') fprintf(fp, "\\n");
                        else if (c == '\t') fprintf(fp, "\\t");
                        else if (c >= 32 && c <= 126) fprintf(fp, "%c", c);
                        else fprintf(fp, "\\x%02x", (unsigned char)c);
                    }
                    fprintf(fp, "\"\n");
                    offset += 32;
                }
                
                // Test very long symbols
                if (offset + 100 < size) {
                    fprintf(fp, "TARGET_INSTRUMENT \"");
                    for (size_t i = 0; i < 100 && offset + i < size; i++) {
                        char c = data[offset + i];
                        if (c >= 'A' && c <= 'Z') fprintf(fp, "%c", c);
                        else if (c >= 'a' && c <= 'z') fprintf(fp, "%c", c);
                        else if (c >= '0' && c <= '9') fprintf(fp, "%c", c);
                        else fprintf(fp, "_");
                    }
                    fprintf(fp, "\"\n");
                    offset += 100;
                }
                
                // Test numeric symbols
                if (offset + 4 < size) {
                    uint32_t numValue = (data[offset] << 24) | (data[offset+1] << 16) | 
                                       (data[offset+2] << 8) | data[offset+3];
                    fprintf(fp, "NUMBER_OF_FIELDS %u\n", numValue % 1000);
                    offset += 4;
                }
                
                // Test floating point symbols
                if (offset + 8 < size) {
                    double floatValue = (double)(data[offset] + data[offset+1]) / 255.0;
                    fprintf(fp, "WEIGHTING_FUNCTION %.6f\n", floatValue);
                    offset += 8;
                }
                
                // Begin data section
                fprintf(fp, "BEGIN_DATA_FORMAT\n");
                
                // Test field names with various patterns
                const char* base_fields[] = {"SAMPLE_ID", "RGB_R", "RGB_G", "RGB_B", 
                                           "XYZ_X", "XYZ_Y", "XYZ_Z", "LAB_L", "LAB_A", "LAB_B"};
                
                for (int i = 0; i < 10; i++) {
                    fprintf(fp, "%s", base_fields[i]);
                    if (i < 9) fprintf(fp, "\t");
                }
                fprintf(fp, "\n");
                
                // Add fuzzed field names
                if (offset + 32 < size) {
                    for (int i = 0; i < 5 && offset + (i * 6) + 6 < size; i++) {
                        fprintf(fp, "\t");
                        for (int j = 0; j < 6; j++) {
                            char c = data[offset + (i * 6) + j];
                            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || 
                                (c >= '0' && c <= '9') || c == '_') {
                                fprintf(fp, "%c", c);
                            } else {
                                fprintf(fp, "X");
                            }
                        }
                    }
                    fprintf(fp, "\n");
                    offset += 30;
                }
                
                fprintf(fp, "END_DATA_FORMAT\n");
                
                fprintf(fp, "BEGIN_DATA\n");
                
                // Generate data rows with various symbol patterns
                int numRows = (data[0] % 20) + 1;
                for (int row = 0; row < numRows && offset < size; row++) {
                    fprintf(fp, "%d", row + 1);
                    
                    // Add numeric data
                    for (int col = 1; col < 10 && offset + col < size; col++) {
                        uint8_t val = data[offset + col];
                        if (col <= 3) { // RGB
                            fprintf(fp, "\t%d", val);
                        } else if (col <= 6) { // XYZ  
                            fprintf(fp, "\t%.3f", val / 255.0);
                        } else { // LAB
                            fprintf(fp, "\t%.2f", (val / 255.0) * 100.0 - 50.0);
                        }
                    }
                    
                    // Add fuzzed data columns
                    if (offset + 10 < size) {
                        for (int i = 0; i < 5 && offset + 10 + i < size; i++) {
                            uint8_t val = data[offset + 10 + i];
                            if (val < 128) {
                                fprintf(fp, "\t%.4f", val / 127.0);
                            } else {
                                fprintf(fp, "\t%d", val);
                            }
                        }
                    }
                    
                    fprintf(fp, "\n");
                    offset = (offset + 15) % size;
                }
                
                fprintf(fp, "END_DATA\n");
                
                fclose(fp);
                
                // Now try to parse the synthetic IT8 file
                cmsHANDLE hSyntheticIT8 = cmsIT8LoadFromFile(NULL, temp_filename2);
                if (hSyntheticIT8) {
                    // Exercise symbol parsing with synthetic data
                    cmsIT8SetSheetIndex(hSyntheticIT8, 0);
                    
                    const char** props = cmsIT8GetPropertyNames(hSyntheticIT8);
                    if (props) {
                        for (int i = 0; props[i] != NULL && i < 50; i++) {
                            const char* val = cmsIT8GetProperty(hSyntheticIT8, props[i]);
                        }
                    }
                    
                    // Test data access with synthetic symbols
                    for (int row = 1; row <= numRows && row <= 20; row++) {
                        char rowStr[16];
                        snprintf(rowStr, sizeof(rowStr), "%d", row);
                        
                        const char* sampleId = cmsIT8GetData(hSyntheticIT8, "SAMPLE_ID", rowStr);
                        const char* rgbR = cmsIT8GetData(hSyntheticIT8, "RGB_R", rowStr);
                        const char* xyzX = cmsIT8GetData(hSyntheticIT8, "XYZ_X", rowStr);
                    }
                    
                    cmsIT8Free(hSyntheticIT8);
                }
            } else {
                close(fd2);
            }
            
            unlink(temp_filename2);
        }
    }

    // Test 3: IT8 with malformed symbols and edge cases
    if (size >= 64) {
        char temp_filename3[] = "/tmp/lcms_it8_bad_XXXXXX";
        int fd3 = mkstemp(temp_filename3);
        if (fd3 != -1) {
            FILE* fp = fdopen(fd3, "w");
            if (fp) {
                fprintf(fp, "IT8.7/2\n");
                
                // Test symbols with boundary conditions
                
                // Very long symbol name
                fprintf(fp, "VERY_LONG_SYMBOL_NAME_");
                for (int i = 0; i < 200 && i < size; i++) {
                    char c = data[i];
                    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
                        fprintf(fp, "%c", c);
                    } else {
                        fprintf(fp, "X");
                    }
                }
                fprintf(fp, " \"test\"\n");
                
                // Empty symbol values
                fprintf(fp, "EMPTY_VALUE \"\"\n");
                
                // Symbol with only quotes
                fprintf(fp, "QUOTE_TEST \"\\\"\"\n");
                
                // Symbol with embedded nulls (will be truncated by fprintf, but tests parsing)
                fprintf(fp, "NULL_TEST \"test");
                if (size > 32) {
                    fputc(0, fp);
                }
                fprintf(fp, "data\"\n");
                
                // Unclosed quotes
                fprintf(fp, "UNCLOSED \"this quote is never closed\n");
                
                // Multiple quotes
                fprintf(fp, "MULTI_QUOTE \"first\" \"second\" \"third\"\n");
                
                // Non-ASCII characters in symbol names
                if (size > 20) {
                    fprintf(fp, "NON_ASCII_");
                    for (int i = 0; i < 10; i++) {
                        unsigned char c = data[i + 10];
                        if (c >= 128) {
                            fprintf(fp, "\\x%02x", c);
                        } else if (c >= 32 && c <= 126) {
                            fprintf(fp, "%c", c);
                        }
                    }
                    fprintf(fp, " \"value\"\n");
                }
                
                // Extremely large numeric values
                if (size >= 8) {
                    uint64_t bigNum = 0;
                    for (int i = 0; i < 8; i++) {
                        bigNum = (bigNum << 8) | data[i];
                    }
                    fprintf(fp, "BIG_NUMBER %llu\n", (unsigned long long)bigNum);
                }
                
                // Special floating point values
                fprintf(fp, "FLOAT_INF 1e999\n");
                fprintf(fp, "FLOAT_NEG_INF -1e999\n");
                fprintf(fp, "FLOAT_NAN nan\n");
                
                // Test data format with problematic symbols
                fprintf(fp, "BEGIN_DATA_FORMAT\n");
                fprintf(fp, "SAMPLE_ID");
                
                // Add field names with edge cases
                if (size > 30) {
                    for (int i = 0; i < 5; i++) {
                        fprintf(fp, "\t");
                        
                        // Generate problematic field names
                        switch (data[i + 20] % 4) {
                            case 0: // Numbers only
                                fprintf(fp, "123456");
                                break;
                            case 1: // Start with number (invalid identifier)
                                fprintf(fp, "9FIELD%d", i);
                                break;
                            case 2: // Special characters
                                fprintf(fp, "FIELD-WITH-DASHES");
                                break;
                            case 3: // Unicode-like (represented as hex)
                                fprintf(fp, "FIELD_\\u%04X", (data[i] << 8) | data[i+1]);
                                break;
                        }
                    }
                }
                fprintf(fp, "\nEND_DATA_FORMAT\n");
                
                fprintf(fp, "BEGIN_DATA\n");
                // Add minimal data to avoid parse errors before symbol testing
                fprintf(fp, "1\t100\t200\t300\t400\t500\n");
                fprintf(fp, "END_DATA\n");
                
                fclose(fp);
                
                // Try to parse malformed IT8
                cmsHANDLE hBadIT8 = cmsIT8LoadFromFile(NULL, temp_filename3);
                if (hBadIT8) {
                    // Try to access the problematic symbols
                    const char** propNames = cmsIT8GetPropertyNames(hBadIT8);
                    if (propNames) {
                        for (int i = 0; propNames[i] != NULL && i < 100; i++) {
                            const char* propValue = cmsIT8GetProperty(hBadIT8, propNames[i]);
                        }
                    }
                    
                    cmsIT8Free(hBadIT8);
                }
            } else {
                close(fd3);
            }
            
            unlink(temp_filename3);
        }
    }

    // Test 4: Memory-based IT8 parsing (if available)
    if (size >= 100) {
        // Create a buffer with IT8 content
        char* it8_buffer = malloc(size + 1000);
        if (it8_buffer) {
            int pos = 0;
            
            pos += sprintf(it8_buffer + pos, "IT8.7/2\n");
            pos += sprintf(it8_buffer + pos, "# Memory-based test\n");
            
            // Add fuzzed properties
            for (int i = 0; i < 5 && i * 20 < size; i++) {
                pos += sprintf(it8_buffer + pos, "FUZZ_PROP_%d \"", i);
                
                for (int j = 0; j < 15 && i * 20 + j < size; j++) {
                    char c = data[i * 20 + j];
                    if (c == '"' || c == '\\') {
                        it8_buffer[pos++] = '\\';
                        it8_buffer[pos++] = c;
                    } else if (c >= 32 && c <= 126) {
                        it8_buffer[pos++] = c;
                    } else {
                        pos += sprintf(it8_buffer + pos, "\\x%02x", (unsigned char)c);
                    }
                }
                pos += sprintf(it8_buffer + pos, "\"\n");
            }
            
            pos += sprintf(it8_buffer + pos, "BEGIN_DATA_FORMAT\nSAMPLE_ID\tVALUE\nEND_DATA_FORMAT\n");
            pos += sprintf(it8_buffer + pos, "BEGIN_DATA\n1\t100\nEND_DATA\n");
            
            it8_buffer[pos] = '\0';
            
            // Save to file and parse (memory parsing not directly available in public API)
            char temp_filename4[] = "/tmp/lcms_it8_mem_XXXXXX";
            int fd4 = mkstemp(temp_filename4);
            if (fd4 != -1) {
                write(fd4, it8_buffer, pos);
                close(fd4);
                
                cmsHANDLE hMemIT8 = cmsIT8LoadFromFile(NULL, temp_filename4);
                if (hMemIT8) {
                    // Test property access
                    for (int i = 0; i < 5; i++) {
                        char propName[32];
                        sprintf(propName, "FUZZ_PROP_%d", i);
                        const char* propValue = cmsIT8GetProperty(hMemIT8, propName);
                    }
                    
                    cmsIT8Free(hMemIT8);
                }
                
                unlink(temp_filename4);
            }
            
            free(it8_buffer);
        }
    }

    return 0;
}