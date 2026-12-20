#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test cmsIT8LoadFromMem for IT8 text parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 10) {
        return 0;
    }

    // Test 1: Direct IT8 parsing from memory
    cmsHANDLE hIT8 = cmsIT8LoadFromMem(NULL, data, (cmsUInt32Number)size);
    if (hIT8) {
        // Test reading various IT8 properties that trigger parsing
        cmsUInt32Number sheetCount = cmsIT8GetSheetCount(hIT8);
        
        for (cmsUInt32Number sheet = 0; sheet < sheetCount && sheet < 10; sheet++) {
            // Set current sheet
            cmsIT8SetSheetType(hIT8, sheet, "");
            
            // Test property reading which exercises lexical parsing
            const char* sheetType = cmsIT8GetSheetType(hIT8, sheet);
            
            // Test table dimensions
            cmsUInt32Number colCount = cmsIT8GetPropertyDbl(hIT8, "NUMBER_OF_FIELDS");
            cmsUInt32Number rowCount = cmsIT8GetPropertyDbl(hIT8, "NUMBER_OF_SETS");
            
            // Limit processing to prevent excessive computation
            if (colCount > 1000) colCount = 1000;
            if (rowCount > 1000) rowCount = 1000;
            
            // Test data reading which triggers ReadSymbol and ReadReal
            for (cmsUInt32Number row = 0; row < rowCount && row < 50; row++) {
                for (cmsUInt32Number col = 0; col < colCount && col < 50; col++) {
                    // Test data retrieval by row/col
                    const char* cellData = cmsIT8GetData(hIT8, row, col);
                    
                    // Test data retrieval by name (if column names exist)
                    if (row == 0) {
                        const char* colName = cmsIT8GetData(hIT8, -1, col);
                        if (colName && strlen(colName) < 100) {
                            // Test named data access
                            cmsFloat64Number dblVal = cmsIT8GetDataDbl(hIT8, row, colName);
                        }
                    }
                }
            }
            
            // Test property enumeration
            for (cmsUInt32Number prop = 0; prop < 50; prop++) {
                const char* propName = cmsIT8EnumProperties(hIT8, prop);
                if (!propName) break;
                
                if (strlen(propName) < 100) {
                    const char* propValue = cmsIT8GetProperty(hIT8, propName);
                    cmsFloat64Number propDbl = cmsIT8GetPropertyDbl(hIT8, propName);
                }
            }
        }
        
        cmsIT8Free(hIT8);
    }

    // Test 2: Test with modified IT8 data to trigger edge cases
    if (size >= 100) {
        uint8_t *modified_data = malloc(size + 1);
        if (modified_data) {
            memcpy(modified_data, data, size);
            modified_data[size] = '\0'; // Ensure null termination
            
            // Test 1: Add malformed header
            char* malformed = (char*)malloc(size + 200);
            if (malformed) {
                strcpy(malformed, "IT8.7/1\n");
                strcat(malformed, "ORIGINATOR \"Fuzzer\"\n");
                strcat(malformed, "NUMBER_OF_FIELDS 999999999\n"); // Large field count
                strcat(malformed, "BEGIN_DATA_FORMAT\n");
                strncat(malformed, (char*)modified_data, size);
                
                cmsHANDLE hIT8_1 = cmsIT8LoadFromMem(NULL, (cmsUInt8Number*)malformed, strlen(malformed));
                if (hIT8_1) cmsIT8Free(hIT8_1);
                
                free(malformed);
            }
            
            // Test 2: Inject malicious property values
            char* prop_test = (char*)malloc(size + 300);
            if (prop_test) {
                strcpy(prop_test, "IT8.7/2\n");
                strcat(prop_test, "ORIGINATOR \"Test\"\n");
                strcat(prop_test, "NUMBER_OF_SETS -1\n"); // Negative value
                strcat(prop_test, "PROPERTY_1 ");
                
                // Add very long property value to test buffer handling
                for (int i = 0; i < 100; i++) {
                    strcat(prop_test, "ABCDEFGHIJ");
                }
                strcat(prop_test, "\n");
                strncat(prop_test, (char*)modified_data, size);
                
                cmsHANDLE hIT8_2 = cmsIT8LoadFromMem(NULL, (cmsUInt8Number*)prop_test, strlen(prop_test));
                if (hIT8_2) cmsIT8Free(hIT8_2);
                
                free(prop_test);
            }
            
            // Test 3: Test with extreme floating point values
            char* float_test = (char*)malloc(size + 500);
            if (float_test) {
                strcpy(float_test, "IT8.7/1\n");
                strcat(float_test, "NUMBER_OF_FIELDS 3\n");
                strcat(float_test, "NUMBER_OF_SETS 1\n");
                strcat(float_test, "BEGIN_DATA_FORMAT\n");
                strcat(float_test, "Col1 Col2 Col3\n");
                strcat(float_test, "END_DATA_FORMAT\n");
                strcat(float_test, "BEGIN_DATA\n");
                strcat(float_test, "1.7976931348623157e+308 "); // DBL_MAX
                strcat(float_test, "-1.7976931348623157e+308 "); // -DBL_MAX
                strcat(float_test, "inf\n"); // Infinity
                strcat(float_test, "END_DATA\n");
                strncat(float_test, (char*)modified_data, 100); // Small portion
                
                cmsHANDLE hIT8_3 = cmsIT8LoadFromMem(NULL, (cmsUInt8Number*)float_test, strlen(float_test));
                if (hIT8_3) {
                    // Try to read the extreme values
                    cmsFloat64Number val1 = cmsIT8GetDataDbl(hIT8_3, 0, "Col1");
                    cmsFloat64Number val2 = cmsIT8GetDataDbl(hIT8_3, 0, "Col2"); 
                    cmsFloat64Number val3 = cmsIT8GetDataDbl(hIT8_3, 0, "Col3");
                    cmsIT8Free(hIT8_3);
                }
                
                free(float_test);
            }
            
            // Test 4: Test with malformed strings and quotes
            char* string_test = (char*)malloc(size + 200);
            if (string_test) {
                strcpy(string_test, "IT8.7/1\n");
                strcat(string_test, "DESCRIPTOR \"Unterminated string\n"); // Missing closing quote
                strcat(string_test, "KEYWORD \"String with embedded \" quotes\"\n");
                strcat(string_test, "NUMBER_OF_FIELDS 1\n");
                strcat(string_test, "BEGIN_DATA_FORMAT\nSAMPLE_NAME\nEND_DATA_FORMAT\n");
                strcat(string_test, "BEGIN_DATA\n\"Unterminated\nEND_DATA\n");
                strncat(string_test, (char*)modified_data, 50);
                
                cmsHANDLE hIT8_4 = cmsIT8LoadFromMem(NULL, (cmsUInt8Number*)string_test, strlen(string_test));
                if (hIT8_4) cmsIT8Free(hIT8_4);
                
                free(string_test);
            }
            
            free(modified_data);
        }
    }

    // Test 3: Create and manipulate IT8 in memory
    cmsHANDLE hIT8_New = cmsIT8Alloc(NULL);
    if (hIT8_New) {
        // Use input data as property values to test validation
        if (size >= 4) {
            char propName[32];
            char propValue[256];
            
            for (size_t i = 0; i < size - 4 && i < 10; i += 4) {
                snprintf(propName, sizeof(propName), "PROP_%zu", i);
                
                // Use portions of input data as property values
                size_t copyLen = (size - i < 255) ? size - i : 255;
                memcpy(propValue, data + i, copyLen);
                propValue[copyLen] = '\0';
                
                // Replace any null bytes with spaces to make valid strings
                for (size_t j = 0; j < copyLen; j++) {
                    if (propValue[j] == '\0') propValue[j] = ' ';
                }
                
                cmsIT8SetPropertyStr(hIT8_New, propName, propValue);
            }
        }
        
        cmsIT8Free(hIT8_New);
    }

    return 0;
}