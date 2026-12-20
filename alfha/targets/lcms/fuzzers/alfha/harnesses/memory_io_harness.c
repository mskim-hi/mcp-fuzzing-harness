#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test MemoryRead and related memory I/O functions for boundary checking vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile parsing that exercises MemoryRead internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading various components will trigger MemoryRead calls
        
        // Read header fields (exercises MemoryRead for header data)
        cmsFloat64Number version = cmsGetProfileVersion(hProfile);
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hProfile);
        
        // Read all tags (each tag read triggers MemoryRead)
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 100; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // Reading tag data triggers multiple MemoryRead calls
                void* tagData = cmsReadTag(hProfile, sig);
            }
        }
        
        // Test profile info retrieval (triggers MemoryRead for text data)
        wchar_t* text;
        cmsInt32Number len = cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
        if (len > 0 && len < 0x10000) {
            text = (wchar_t*)malloc(len);
            if (text) {
                cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", text, len);
                free(text);
            }
        }
        
        // Use variables to avoid warnings
        (void)version; (void)colorSpace; (void)pcs; (void)deviceClass;
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profiles with crafted headers to stress MemoryRead bounds checking
    if (size >= 256) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Test 1: Profile with size larger than actual data
            if (size >= 128) {
                // Set profile size to be much larger than actual data
                uint32_t fake_size = size * 10;
                crafted_data[0] = (fake_size >> 24) & 0xFF;
                crafted_data[1] = (fake_size >> 16) & 0xFF;
                crafted_data[2] = (fake_size >> 8) & 0xFF;
                crafted_data[3] = fake_size & 0xFF;
                
                cmsHPROFILE hFakeSize = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                if (hFakeSize) {
                    // Try to read tags (should trigger MemoryRead boundary checks)
                    cmsInt32Number count = cmsGetTagCount(hFakeSize);
                    for (cmsInt32Number i = 0; i < count && i < 10; i++) {
                        cmsTagSignature sig = cmsGetTagSignature(hFakeSize, i);
                        if (sig != 0) {
                            void* tag = cmsReadTag(hFakeSize, sig);
                        }
                    }
                    cmsCloseProfile(hFakeSize);
                }
            }
            
            // Test 2: Profile with extreme tag offsets
            if (size >= 200) {
                memcpy(crafted_data, data, size);
                
                // Set basic profile header
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // Set tag count
                crafted_data[128] = 0; crafted_data[129] = 0;
                crafted_data[130] = 0; crafted_data[131] = 2; // 2 tags
                
                // Tag 1: Offset pointing near end of data
                memcpy(crafted_data + 132, "wtpt", 4);
                crafted_data[136] = (size - 20) >> 24;
                crafted_data[137] = (size - 20) >> 16;
                crafted_data[138] = (size - 20) >> 8;
                crafted_data[139] = (size - 20) & 0xFF; // Offset near end
                crafted_data[140] = 0; crafted_data[141] = 0;
                crafted_data[142] = 0; crafted_data[143] = 20; // Size 20 bytes
                
                // Tag 2: Offset pointing beyond data
                memcpy(crafted_data + 144, "cprt", 4);
                crafted_data[148] = (size + 100) >> 24;
                crafted_data[149] = (size + 100) >> 16;
                crafted_data[150] = (size + 100) >> 8;
                crafted_data[151] = (size + 100) & 0xFF; // Beyond data
                crafted_data[152] = 0; crafted_data[153] = 0;
                crafted_data[154] = 0; crafted_data[155] = 50; // Size 50 bytes
                
                cmsHPROFILE hBadOffset = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                if (hBadOffset) {
                    // Try to read the problematic tags
                    void* wtpt = cmsReadTag(hBadOffset, cmsSigWhitePointTag);
                    void* cprt = cmsReadTag(hBadOffset, cmsSigCopyrightTag);
                    cmsCloseProfile(hBadOffset);
                }
            }
            
            // Test 3: Overlapping tag data to test MemoryRead with shared regions
            if (size >= 300) {
                memcpy(crafted_data, data, size);
                
                // Basic header
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // 3 tags with overlapping data regions
                crafted_data[128] = 0; crafted_data[129] = 0;
                crafted_data[130] = 0; crafted_data[131] = 3;
                
                size_t base_offset = 200;
                
                // Tag 1
                memcpy(crafted_data + 132, "rXYZ", 4);
                crafted_data[136] = (base_offset >> 24) & 0xFF;
                crafted_data[137] = (base_offset >> 16) & 0xFF;
                crafted_data[138] = (base_offset >> 8) & 0xFF;
                crafted_data[139] = base_offset & 0xFF;
                crafted_data[140] = 0; crafted_data[141] = 0;
                crafted_data[142] = 0; crafted_data[143] = 50;
                
                // Tag 2: Overlapping with Tag 1
                memcpy(crafted_data + 144, "gXYZ", 4);
                crafted_data[148] = ((base_offset + 10) >> 24) & 0xFF;
                crafted_data[149] = ((base_offset + 10) >> 16) & 0xFF;
                crafted_data[150] = ((base_offset + 10) >> 8) & 0xFF;
                crafted_data[151] = (base_offset + 10) & 0xFF;
                crafted_data[152] = 0; crafted_data[153] = 0;
                crafted_data[154] = 0; crafted_data[155] = 50;
                
                // Tag 3: Overlapping with both
                memcpy(crafted_data + 156, "bXYZ", 4);
                crafted_data[160] = ((base_offset + 20) >> 24) & 0xFF;
                crafted_data[161] = ((base_offset + 20) >> 16) & 0xFF;
                crafted_data[162] = ((base_offset + 20) >> 8) & 0xFF;
                crafted_data[163] = (base_offset + 20) & 0xFF;
                crafted_data[164] = 0; crafted_data[165] = 0;
                crafted_data[166] = 0; crafted_data[167] = 50;
                
                // Put some XYZ data at the base offset
                if (base_offset + 70 < size) {
                    memcpy(crafted_data + base_offset, "XYZ ", 4);
                    // Fill with fuzz data
                    for (size_t i = 0; i < 66 && base_offset + 4 + i < size; i++) {
                        crafted_data[base_offset + 4 + i] = data[i % size];
                    }
                }
                
                cmsHPROFILE hOverlap = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                if (hOverlap) {
                    void* rXYZ = cmsReadTag(hOverlap, cmsSigRedColorantTag);
                    void* gXYZ = cmsReadTag(hOverlap, cmsSigGreenColorantTag);
                    void* bXYZ = cmsReadTag(hOverlap, cmsSigBlueColorantTag);
                    cmsCloseProfile(hOverlap);
                }
            }
            
            free(crafted_data);
        }
    }

    // Test 4: Test with very large tag sizes to stress MemoryRead allocation
    if (size >= 512) {
        uint8_t *large_data = malloc(size);
        if (large_data) {
            memcpy(large_data, data, size);
            
            // Set up basic profile
            large_data[0] = (size >> 24) & 0xFF;
            large_data[1] = (size >> 16) & 0xFF;
            large_data[2] = (size >> 8) & 0xFF;
            large_data[3] = size & 0xFF;
            
            memcpy(large_data + 12, "mntr", 4);
            memcpy(large_data + 16, "RGB ", 4);
            memcpy(large_data + 20, "XYZ ", 4);
            
            // Single tag with very large size
            large_data[128] = 0; large_data[129] = 0;
            large_data[130] = 0; large_data[131] = 1;
            
            memcpy(large_data + 132, "desc", 4);
            large_data[136] = 0; large_data[137] = 0;
            large_data[138] = 0; large_data[139] = 200; // Offset
            
            // Set tag size to most of remaining data
            uint32_t tag_size = size - 200;
            large_data[140] = (tag_size >> 24) & 0xFF;
            large_data[141] = (tag_size >> 16) & 0xFF;
            large_data[142] = (tag_size >> 8) & 0xFF;
            large_data[143] = tag_size & 0xFF;
            
            // Create MLU data at offset 200
            if (size > 250) {
                memcpy(large_data + 200, "mluc", 4);
                large_data[204] = 0; large_data[205] = 0;
                large_data[206] = 0; large_data[207] = 0;
                
                // Number of records
                large_data[208] = 0; large_data[209] = 0;
                large_data[210] = 0; large_data[211] = 1;
                
                // Record size
                large_data[212] = 0; large_data[213] = 0;
                large_data[214] = 0; large_data[215] = 12;
                
                // Record data
                large_data[216] = 'e'; large_data[217] = 'n';
                large_data[218] = 'U'; large_data[219] = 'S';
                
                // String length (very large)
                uint32_t str_len = tag_size - 50;
                large_data[220] = (str_len >> 24) & 0xFF;
                large_data[221] = (str_len >> 16) & 0xFF;
                large_data[222] = (str_len >> 8) & 0xFF;
                large_data[223] = str_len & 0xFF;
                
                // String offset
                large_data[224] = 0; large_data[225] = 0;
                large_data[226] = 0; large_data[227] = 30;
            }
            
            cmsHPROFILE hLarge = cmsOpenProfileFromMem(large_data, (cmsUInt32Number)size);
            if (hLarge) {
                // Try to read the large tag (will stress MemoryRead)
                void* desc = cmsReadTag(hLarge, cmsSigProfileDescriptionTag);
                cmsCloseProfile(hLarge);
            }
            
            free(large_data);
        }
    }

    // Test 5: Test MemoryRead with various data alignment scenarios
    if (size >= 128) {
        // Test profiles with odd offsets and sizes
        for (int alignment = 1; alignment <= 8; alignment++) {
            if (size >= 128 + alignment) {
                uint8_t *aligned_data = malloc(size + alignment);
                if (aligned_data) {
                    // Offset the data by 'alignment' bytes
                    memcpy(aligned_data + alignment, data, size);
                    
                    // Adjust the first few bytes if needed to make a valid header
                    if (size >= 128) {
                        aligned_data[alignment + 0] = (size >> 24) & 0xFF;
                        aligned_data[alignment + 1] = (size >> 16) & 0xFF;
                        aligned_data[alignment + 2] = (size >> 8) & 0xFF;
                        aligned_data[alignment + 3] = size & 0xFF;
                        
                        memcpy(aligned_data + alignment + 12, "mntr", 4);
                        memcpy(aligned_data + alignment + 16, "RGB ", 4);
                        memcpy(aligned_data + alignment + 20, "XYZ ", 4);
                    }
                    
                    cmsHPROFILE hAligned = cmsOpenProfileFromMem(
                        aligned_data + alignment, (cmsUInt32Number)size);
                    if (hAligned) {
                        // Basic operations to trigger MemoryRead
                        cmsColorSpaceSignature cs = cmsGetColorSpace(hAligned);
                        cmsInt32Number tagCount = cmsGetTagCount(hAligned);
                        cmsCloseProfile(hAligned);
                    }
                    
                    free(aligned_data);
                }
            }
        }
    }

    return 0;
}