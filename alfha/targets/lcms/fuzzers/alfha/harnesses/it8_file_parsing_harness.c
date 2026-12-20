#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include "lcms2.h"

// Test cmsIT8LoadFromFile for file-based IT8 parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 10) {
        return 0;
    }

    // Create a temporary file to test file-based parsing
    char temp_filename[] = "/tmp/lcms_fuzz_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd == -1) {
        return 0;
    }
    
    // Write fuzzing data to the temporary file
    if (write(fd, data, size) != (ssize_t)size) {
        close(fd);
        unlink(temp_filename);
        return 0;
    }
    close(fd);

    // Test 1: Basic file parsing
    cmsHANDLE hIT8 = cmsIT8LoadFromFile(NULL, temp_filename);
    if (hIT8) {
        // Exercise the same parsing functionality as memory version
        cmsUInt32Number sheetCount = cmsIT8GetSheetCount(hIT8);
        
        for (cmsUInt32Number sheet = 0; sheet < sheetCount && sheet < 10; sheet++) {
            // Test property reading which exercises file-based lexical parsing
            const char* sheetType = cmsIT8GetSheetType(hIT8, sheet);
            
            // Test table dimensions
            cmsUInt32Number colCount = cmsIT8GetPropertyDbl(hIT8, "NUMBER_OF_FIELDS");
            cmsUInt32Number rowCount = cmsIT8GetPropertyDbl(hIT8, "NUMBER_OF_SETS");
            
            // Limit processing to prevent excessive computation
            if (colCount > 100) colCount = 100;
            if (rowCount > 100) rowCount = 100;
            
            // Test data reading which triggers file-based ReadSymbol and ReadReal
            for (cmsUInt32Number row = 0; row < rowCount && row < 20; row++) {
                for (cmsUInt32Number col = 0; col < colCount && col < 20; col++) {
                    const char* cellData = cmsIT8GetData(hIT8, row, col);
                    
                    if (row == 0) {
                        const char* colName = cmsIT8GetData(hIT8, -1, col);
                        if (colName && strlen(colName) < 100) {
                            cmsFloat64Number dblVal = cmsIT8GetDataDbl(hIT8, row, colName);
                        }
                    }
                }
            }
            
            // Test property enumeration
            for (cmsUInt32Number prop = 0; prop < 30; prop++) {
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

    // Test 2: Create various malformed IT8 files
    if (size >= 50) {
        // Test 1: Create file with malformed header
        char malformed_filename[] = "/tmp/lcms_malformed_XXXXXX";
        int mal_fd = mkstemp(malformed_filename);
        if (mal_fd != -1) {
            const char* malformed_header = 
                "IT8.7/1\n"
                "ORIGINATOR \"Fuzzer\"\n"
                "NUMBER_OF_FIELDS 4294967295\n"  // Max uint32
                "NUMBER_OF_SETS 4294967295\n"    // Max uint32
                "BEGIN_DATA_FORMAT\n";
            
            write(mal_fd, malformed_header, strlen(malformed_header));
            write(mal_fd, data, (size > 500) ? 500 : size); // Append some fuzz data
            close(mal_fd);
            
            cmsHANDLE hMalformed = cmsIT8LoadFromFile(NULL, malformed_filename);
            if (hMalformed) cmsIT8Free(hMalformed);
            
            unlink(malformed_filename);
        }
        
        // Test 2: File with extreme string values
        char string_filename[] = "/tmp/lcms_strings_XXXXXX";
        int str_fd = mkstemp(string_filename);
        if (str_fd != -1) {
            const char* string_test_header = 
                "IT8.7/2\n"
                "DESCRIPTOR \"";
            
            write(str_fd, string_test_header, strlen(string_test_header));
            
            // Write a very long string
            for (int i = 0; i < 10000 && i < size; i++) {
                char c = data[i % size];
                // Avoid null bytes and quotes in the string
                if (c == '\0') c = 'A';
                if (c == '"') c = 'B';
                write(str_fd, &c, 1);
            }
            
            const char* string_test_footer = 
                "\"\n"
                "NUMBER_OF_FIELDS 2\n"
                "BEGIN_DATA_FORMAT\nCol1 Col2\nEND_DATA_FORMAT\n"
                "BEGIN_DATA\n1.0 2.0\nEND_DATA\n";
            
            write(str_fd, string_test_footer, strlen(string_test_footer));
            close(str_fd);
            
            cmsHANDLE hStringTest = cmsIT8LoadFromFile(NULL, string_filename);
            if (hStringTest) {
                const char* desc = cmsIT8GetProperty(hStringTest, "DESCRIPTOR");
                cmsIT8Free(hStringTest);
            }
            
            unlink(string_filename);
        }
        
        // Test 3: File with floating point edge cases
        char float_filename[] = "/tmp/lcms_floats_XXXXXX";
        int flt_fd = mkstemp(float_filename);
        if (flt_fd != -1) {
            const char* float_test = 
                "IT8.7/1\n"
                "NUMBER_OF_FIELDS 5\n"
                "NUMBER_OF_SETS 3\n"
                "BEGIN_DATA_FORMAT\n"
                "Col1 Col2 Col3 Col4 Col5\n"
                "END_DATA_FORMAT\n"
                "BEGIN_DATA\n"
                "1.7976931348623157e+308 "  // DBL_MAX
                "-1.7976931348623157e+308 " // -DBL_MAX  
                "2.2250738585072014e-308 "  // DBL_MIN
                "inf "                      // Infinity
                "nan\n"                     // NaN
                "1e10000 "                  // Overflow
                "-1e10000 "                 // Negative overflow
                "1e-10000 "                 // Underflow
                "1.23456789012345678901234567890 " // High precision
                "0.0\n";                    // Normal zero
            
            write(flt_fd, float_test, strlen(float_test));
            
            // Add some fuzz data as additional row
            write(flt_fd, data, (size > 100) ? 100 : size);
            write(flt_fd, "\n", 1);
            
            const char* end_data = "END_DATA\n";
            write(flt_fd, end_data, strlen(end_data));
            close(flt_fd);
            
            cmsHANDLE hFloatTest = cmsIT8LoadFromFile(NULL, float_filename);
            if (hFloatTest) {
                // Try to read the extreme float values
                for (int row = 0; row < 3; row++) {
                    for (int col = 0; col < 5; col++) {
                        cmsFloat64Number val = cmsIT8GetDataDbl(hFloatTest, row, col);
                    }
                }
                cmsIT8Free(hFloatTest);
            }
            
            unlink(float_filename);
        }
        
        // Test 4: File with malformed structure
        char struct_filename[] = "/tmp/lcms_struct_XXXXXX";
        int struct_fd = mkstemp(struct_filename);
        if (struct_fd != -1) {
            // Create file with missing sections and malformed structure
            const char* struct_test = 
                "IT8.7/1\n"
                "MISSING_QUOTES property_value\n"
                "NESTED \"quotes \"inside\" quotes\"\n"
                "UNCLOSED_QUOTE \"this quote never ends\n"
                "EMPTY_PROPERTY \"\"\n"
                "NO_VALUE_PROPERTY\n"
                "NEGATIVE_FIELDS -5\n"
                "ZERO_FIELDS 0\n"
                "BEGIN_DATA_FORMAT\n";  // Missing END_DATA_FORMAT
            
            write(struct_fd, struct_test, strlen(struct_test));
            write(struct_fd, data, (size > 200) ? 200 : size);
            close(struct_fd);
            
            cmsHANDLE hStructTest = cmsIT8LoadFromFile(NULL, struct_filename);
            if (hStructTest) cmsIT8Free(hStructTest);
            
            unlink(struct_filename);
        }
        
        // Test 5: Large file to test file I/O limits
        if (size >= 100) {
            char large_filename[] = "/tmp/lcms_large_XXXXXX";
            int large_fd = mkstemp(large_filename);
            if (large_fd != -1) {
                const char* large_header = 
                    "IT8.7/1\n"
                    "NUMBER_OF_FIELDS 10\n"
                    "NUMBER_OF_SETS 1000\n"
                    "BEGIN_DATA_FORMAT\n"
                    "C1 C2 C3 C4 C5 C6 C7 C8 C9 C10\n"
                    "END_DATA_FORMAT\n"
                    "BEGIN_DATA\n";
                
                write(large_fd, large_header, strlen(large_header));
                
                // Write many rows of data using fuzz input
                for (int row = 0; row < 100; row++) { // Reasonable limit
                    for (int col = 0; col < 10; col++) {
                        char val[32];
                        double fuzz_val = (double)(data[(row * 10 + col) % size]) / 255.0;
                        snprintf(val, sizeof(val), "%.6f ", fuzz_val);
                        write(large_fd, val, strlen(val));
                    }
                    write(large_fd, "\n", 1);
                }
                
                const char* large_footer = "END_DATA\n";
                write(large_fd, large_footer, strlen(large_footer));
                close(large_fd);
                
                cmsHANDLE hLargeTest = cmsIT8LoadFromFile(NULL, large_filename);
                if (hLargeTest) {
                    // Try to read some data from the large file
                    for (int row = 0; row < 10; row++) {
                        for (int col = 0; col < 5; col++) {
                            cmsFloat64Number val = cmsIT8GetDataDbl(hLargeTest, row, col);
                        }
                    }
                    cmsIT8Free(hLargeTest);
                }
                
                unlink(large_filename);
            }
        }
    }

    // Clean up the original temporary file
    unlink(temp_filename);
    
    return 0;
}