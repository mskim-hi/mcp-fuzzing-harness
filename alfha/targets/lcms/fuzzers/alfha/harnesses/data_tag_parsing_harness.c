#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Data_Read for binary data parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 20) {
        return 0; // Need minimum size for meaningful data tag
    }

    // Test 1: Data tag parsing through profile loading
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test common data tags that use Type_Data_Read
        cmsICCData* ps2_data = (cmsICCData*)cmsReadTag(hProfile, cmsSigPs2CRDVMSizeTag);
        if (ps2_data) {
            // Verify data structure integrity
            if (ps2_data->len > 0 && ps2_data->len < 0x10000000) { // 256MB limit
                if (ps2_data->data) {
                    // Test data access patterns
                    uint32_t check_len = (ps2_data->len < 1024) ? ps2_data->len : 1024;
                    uint32_t checksum = 0;
                    
                    for (uint32_t i = 0; i < check_len; i++) {
                        checksum += ((uint8_t*)ps2_data->data)[i];
                    }
                    
                    // Test boundary access
                    if (ps2_data->len > 0) {
                        volatile uint8_t first_byte = ((uint8_t*)ps2_data->data)[0];
                        volatile uint8_t last_byte = ((uint8_t*)ps2_data->data)[ps2_data->len - 1];
                        (void)first_byte; (void)last_byte;
                    }
                }
            }
        }

        // Test PostScript-related data tags
        cmsICCData* ps2_csa = (cmsICCData*)cmsReadTag(hProfile, cmsSigPs2CSATag);
        cmsICCData* ps2_crd = (cmsICCData*)cmsReadTag(hProfile, cmsSigPs2RenderingIntentTag);
        
        if (ps2_csa && ps2_csa->data && ps2_csa->len > 0 && ps2_csa->len < 0x100000) {
            // Test PostScript CSA data parsing
            char* ps_text = (char*)ps2_csa->data;
            uint32_t text_len = ps2_csa->len;
            
            // Look for PostScript keywords (potential parsing targets)
            const char* keywords[] = {"/ColorSpace", "/RangeABC", "/MatrixABC", "/WhitePoint"};
            for (size_t k = 0; k < sizeof(keywords)/sizeof(keywords[0]); k++) {
                char* found = strstr(ps_text, keywords[k]);
                if (found && found < ps_text + text_len) {
                    // Found PostScript keyword - test surrounding data
                    ptrdiff_t offset = found - ps_text;
                    uint32_t remaining = text_len - offset;
                    
                    if (remaining > strlen(keywords[k])) {
                        // Test parsing data after keyword
                        char* value_start = found + strlen(keywords[k]);
                        uint32_t scan_len = (remaining < 100) ? remaining : 100;
                        
                        for (uint32_t scan = 0; scan < scan_len; scan++) {
                            if (value_start[scan] == '\0') break;
                            // Process character - looking for parsing edge cases
                        }
                    }
                }
            }
        }

        if (ps2_crd && ps2_crd->data && ps2_crd->len > 0 && ps2_crd->len < 0x100000) {
            // Test CRD data for binary patterns
            uint8_t* binary_data = (uint8_t*)ps2_crd->data;
            uint32_t data_len = ps2_crd->len;
            
            // Test for embedded null bytes and binary patterns
            uint32_t null_count = 0;
            uint32_t high_bit_count = 0;
            
            for (uint32_t i = 0; i < data_len; i++) {
                if (binary_data[i] == 0) null_count++;
                if (binary_data[i] & 0x80) high_bit_count++;
            }
            
            // Analyze data pattern
            float null_ratio = (float)null_count / data_len;
            float high_bit_ratio = (float)high_bit_count / data_len;
            
            if (null_ratio > 0.5 || high_bit_ratio > 0.5) {
                // Potential binary data pattern
            }
        }

        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic data tags with various sizes and patterns
    if (size >= 64) {
        cmsHPROFILE hSyntheticProfile = cmsCreateProfilePlaceholder(NULL);
        if (hSyntheticProfile) {
            // Test various data sizes
            uint32_t data_sizes[] = {
                0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384
            };
            
            for (size_t s = 0; s < sizeof(data_sizes)/sizeof(data_sizes[0]) && s < 10; s++) {
                uint32_t test_size = data_sizes[s];
                if (test_size > size) test_size = size;
                
                cmsICCData test_data;
                test_data.len = test_size;
                test_data.flag = 0;
                
                if (test_size > 0) {
                    test_data.data = malloc(test_size);
                    if (test_data.data) {
                        // Fill with fuzzer data
                        memcpy(test_data.data, data, test_size);
                        
                        // Test writing and reading data tag
                        cmsTagSignature test_sig = cmsSigPs2CRDVMSizeTag;
                        if (cmsWriteTag(hSyntheticProfile, test_sig, &test_data)) {
                            // Read back the data
                            cmsICCData* read_back = (cmsICCData*)cmsReadTag(hSyntheticProfile, test_sig);
                            if (read_back) {
                                // Verify data integrity
                                if (read_back->len == test_size && 
                                    read_back->data && 
                                    memcmp(read_back->data, test_data.data, test_size) == 0) {
                                    // Data integrity verified
                                } else {
                                    // Data corruption detected
                                }
                            }
                        }
                        
                        free(test_data.data);
                    }
                } else {
                    // Test zero-length data
                    test_data.data = NULL;
                    cmsWriteTag(hSyntheticProfile, cmsSigPs2CRDVMSizeTag, &test_data);
                }
            }

            cmsCloseProfile(hSyntheticProfile);
        }
    }

    // Test 3: Large data block handling
    if (size >= 128) {
        uint32_t large_size = *(uint32_t*)(data) % 0x100000; // Up to 1MB
        if (large_size < 1000) large_size = 1000; // Minimum meaningful size
        
        cmsHPROFILE hLargeProfile = cmsCreateProfilePlaceholder(NULL);
        if (hLargeProfile) {
            uint8_t* large_data = (uint8_t*)malloc(large_size);
            if (large_data) {
                // Create pattern from fuzzer input
                for (uint32_t i = 0; i < large_size; i++) {
                    large_data[i] = data[i % size];
                }
                
                // Insert specific patterns that might trigger parsing bugs
                if (large_size >= 32) {
                    // Embed potential format signatures
                    memcpy(large_data + 0, "%!PS-Adobe", 10); // PostScript header
                    memcpy(large_data + large_size - 16, "%%EOF\x00\x00\x00", 8); // PostScript footer
                    
                    // Embed potential overflow triggers
                    *(uint32_t*)(large_data + 16) = 0xFFFFFFFF;
                    *(uint32_t*)(large_data + 20) = 0x7FFFFFFF;
                    *(uint32_t*)(large_data + 24) = large_size;
                    *(uint32_t*)(large_data + 28) = large_size - 1;
                }
                
                cmsICCData large_icc_data;
                large_icc_data.len = large_size;
                large_icc_data.data = large_data;
                large_icc_data.flag = 0;
                
                // Test writing large data tag
                if (cmsWriteTag(hLargeProfile, cmsSigPs2CSATag, &large_icc_data)) {
                    // Try to read it back multiple times
                    for (int read_attempt = 0; read_attempt < 3; read_attempt++) {
                        cmsICCData* read_large = (cmsICCData*)cmsReadTag(hLargeProfile, cmsSigPs2CSATag);
                        if (read_large && read_large->data && read_large->len == large_size) {
                            // Test random access patterns in large data
                            uint32_t test_offsets[] = {
                                0, 1, large_size/4, large_size/2, 3*large_size/4, large_size-1
                            };
                            
                            for (size_t offset_idx = 0; offset_idx < sizeof(test_offsets)/sizeof(test_offsets[0]); offset_idx++) {
                                uint32_t offset = test_offsets[offset_idx];
                                if (offset < large_size) {
                                    volatile uint8_t test_byte = ((uint8_t*)read_large->data)[offset];
                                    if (test_byte != large_data[offset]) {
                                        // Data corruption in large block
                                    }
                                }
                            }
                        }
                    }
                }
                
                free(large_data);
            }
            
            cmsCloseProfile(hLargeProfile);
        }
    }

    // Test 4: Data alignment and padding issues
    if (size >= 32) {
        cmsHPROFILE hAlignProfile = cmsCreateProfilePlaceholder(NULL);
        if (hAlignProfile) {
            // Test various alignment scenarios
            for (int align_offset = 1; align_offset < 8; align_offset++) {
                uint32_t align_size = 64 + align_offset; // Non-aligned size
                
                uint8_t* align_data = (uint8_t*)malloc(align_size);
                if (align_data) {
                    // Fill with pattern
                    for (uint32_t i = 0; i < align_size; i++) {
                        align_data[i] = data[(i + align_offset) % size];
                    }
                    
                    cmsICCData align_icc_data;
                    align_icc_data.len = align_size;
                    align_icc_data.data = align_data;
                    align_icc_data.flag = 0;
                    
                    // Use different tag signatures to avoid conflicts
                    cmsTagSignature align_sig = cmsSigPs2CSATag + align_offset;
                    
                    if (cmsWriteTag(hAlignProfile, align_sig, &align_icc_data)) {
                        cmsICCData* read_align = (cmsICCData*)cmsReadTag(hAlignProfile, align_sig);
                        if (read_align && read_align->data) {
                            // Test data integrity with alignment
                            uint32_t check_size = (read_align->len < align_size) ? read_align->len : align_size;
                            for (uint32_t i = 0; i < check_size; i++) {
                                if (((uint8_t*)read_align->data)[i] != align_data[i]) {
                                    // Alignment-related corruption
                                    break;
                                }
                            }
                        }
                    }
                    
                    free(align_data);
                }
            }
            
            cmsCloseProfile(hAlignProfile);
        }
    }

    // Test 5: Data with embedded structures
    if (size >= 96) {
        cmsHPROFILE hStructProfile = cmsCreateProfilePlaceholder(NULL);
        if (hStructProfile) {
            // Create data that looks like it contains structured information
            uint32_t struct_size = 256;
            uint8_t* struct_data = (uint8_t*)malloc(struct_size);
            if (struct_data) {
                // Initialize with fuzzer data
                memcpy(struct_data, data, (size < struct_size) ? size : struct_size);
                
                // Embed various structured patterns
                *(uint32_t*)(struct_data + 0) = 0x12345678; // Magic number
                *(uint32_t*)(struct_data + 4) = struct_size; // Size field
                *(uint32_t*)(struct_data + 8) = 16; // Header size
                *(uint32_t*)(struct_data + 12) = struct_size - 16; // Data size
                
                // Embed potential string data
                const char* test_strings[] = {
                    "ColorSpace", "RenderingIntent", "WhitePoint", "BlackPoint"
                };
                
                uint32_t string_offset = 16;
                for (size_t str_idx = 0; str_idx < sizeof(test_strings)/sizeof(test_strings[0]); str_idx++) {
                    if (string_offset + strlen(test_strings[str_idx]) < struct_size) {
                        strcpy((char*)(struct_data + string_offset), test_strings[str_idx]);
                        string_offset += strlen(test_strings[str_idx]) + 1;
                    }
                }
                
                // Embed potential numerical data
                for (uint32_t num_idx = string_offset; num_idx + 4 < struct_size; num_idx += 4) {
                    *(float*)(struct_data + num_idx) = (float)(data[num_idx % size]) / 255.0f;
                }
                
                cmsICCData struct_icc_data;
                struct_icc_data.len = struct_size;
                struct_icc_data.data = struct_data;
                struct_icc_data.flag = 0;
                
                if (cmsWriteTag(hStructProfile, cmsSigPs2RenderingIntentTag, &struct_icc_data)) {
                    cmsICCData* read_struct = (cmsICCData*)cmsReadTag(hStructProfile, cmsSigPs2RenderingIntentTag);
                    if (read_struct && read_struct->data) {
                        // Verify structured data integrity
                        uint32_t* struct_header = (uint32_t*)read_struct->data;
                        if (read_struct->len >= 16 &&
                            struct_header[0] == 0x12345678 &&
                            struct_header[1] == struct_size) {
                            // Structure appears intact
                            
                            // Test string parsing within the data
                            char* string_area = (char*)read_struct->data + 16;
                            uint32_t string_area_size = read_struct->len - 16;
                            
                            for (uint32_t scan = 0; scan < string_area_size - 1; scan++) {
                                if (string_area[scan] == '\0') {
                                    // Found null terminator, check if followed by valid string
                                    if (scan + 1 < string_area_size && 
                                        isprint(string_area[scan + 1])) {
                                        // Potential start of next string
                                    }
                                }
                            }
                        }
                    }
                }
                
                free(struct_data);
            }
            
            cmsCloseProfile(hStructProfile);
        }
    }

    return 0;
}