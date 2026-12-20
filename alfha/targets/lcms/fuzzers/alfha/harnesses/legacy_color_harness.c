#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_NamedColor_Read for legacy named color parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile parsing that exercises Type_NamedColor_Read internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading named color tags triggers Type_NamedColor_Read
        void* namedColorData = cmsReadTag(hProfile, cmsSigNamedColorTag);
        void* namedColor2Data = cmsReadTag(hProfile, cmsSigNamedColor2Tag);
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profiles with crafted named color tags
    if (size >= 256) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Set up basic profile header
            crafted_data[0] = (size >> 24) & 0xFF;
            crafted_data[1] = (size >> 16) & 0xFF;
            crafted_data[2] = (size >> 8) & 0xFF;
            crafted_data[3] = size & 0xFF;
            
            memcpy(crafted_data + 12, "mntr", 4);
            memcpy(crafted_data + 16, "RGB ", 4);
            memcpy(crafted_data + 20, "XYZ ", 4);
            
            // Set tag count to 1
            crafted_data[128] = 0; crafted_data[129] = 0;
            crafted_data[130] = 0; crafted_data[131] = 1;
            
            // Named color tag (legacy version)
            memcpy(crafted_data + 132, "ncol", 4);
            crafted_data[136] = 0; crafted_data[137] = 0;
            crafted_data[138] = 0; crafted_data[139] = 200; // Offset
            
            uint32_t tag_size = size - 200 - 50;
            if (tag_size > size) tag_size = 50;
            crafted_data[140] = (tag_size >> 24) & 0xFF;
            crafted_data[141] = (tag_size >> 16) & 0xFF;
            crafted_data[142] = (tag_size >> 8) & 0xFF;
            crafted_data[143] = tag_size & 0xFF;
            
            // Create named color data at offset 200
            if (size >= 250) {
                memcpy(crafted_data + 200, "ncol", 4); // Type signature
                crafted_data[204] = 0; crafted_data[205] = 0;
                crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                
                // Vendor specific flag - extract from fuzz data
                uint32_t vendorFlag = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
                crafted_data[208] = (vendorFlag >> 24) & 0xFF;
                crafted_data[209] = (vendorFlag >> 16) & 0xFF;
                crafted_data[210] = (vendorFlag >> 8) & 0xFF;
                crafted_data[211] = vendorFlag & 0xFF;
                
                // Number of named colors - extract from fuzz data, limit to reasonable range
                uint32_t colorCount = (data[4] % 100) + 1; // 1-100 colors
                crafted_data[212] = (colorCount >> 24) & 0xFF;
                crafted_data[213] = (colorCount >> 16) & 0xFF;
                crafted_data[214] = (colorCount >> 8) & 0xFF;
                crafted_data[215] = colorCount & 0xFF;
                
                // Device coordinates per color (typically 3 for RGB)
                uint32_t deviceCoords = (data[5] % 4) + 1; // 1-4 coordinates
                crafted_data[216] = (deviceCoords >> 24) & 0xFF;
                crafted_data[217] = (deviceCoords >> 16) & 0xFF;
                crafted_data[218] = (deviceCoords >> 8) & 0xFF;
                crafted_data[219] = deviceCoords & 0xFF;
                
                // Prefix for color names (32 bytes)
                size_t prefix_start = 220;
                for (size_t i = 0; i < 32 && prefix_start + i < size && i + 6 < size; i++) {
                    crafted_data[prefix_start + i] = data[i + 6];
                }
                
                // Suffix for color names (32 bytes)  
                size_t suffix_start = 252;
                for (size_t i = 0; i < 32 && suffix_start + i < size && i + 38 < size; i++) {
                    crafted_data[suffix_start + i] = data[i + 38];
                }
                
                // Named color data entries
                size_t entry_start = 284;
                size_t bytes_per_entry = 32 + (deviceCoords * 2); // 32 byte name + device coords
                
                for (uint32_t i = 0; i < colorCount && entry_start + bytes_per_entry <= size; i++) {
                    size_t name_offset = entry_start + (i * bytes_per_entry);
                    
                    // Color name (32 bytes, null-terminated)
                    for (size_t j = 0; j < 32 && name_offset + j < size; j++) {
                        size_t data_idx = (i * 32 + j + 70) % size;
                        crafted_data[name_offset + j] = data[data_idx];
                        
                        // Ensure some names are null-terminated
                        if (j == 31 || (j > 10 && data[data_idx] == 0)) {
                            crafted_data[name_offset + j] = 0;
                            break;
                        }
                    }
                    
                    // Device coordinates (2 bytes each, big-endian)
                    size_t coord_offset = name_offset + 32;
                    for (uint32_t k = 0; k < deviceCoords && coord_offset + 1 < size; k++) {
                        size_t data_idx = (i * deviceCoords + k + 102) % size;
                        crafted_data[coord_offset + (k * 2)] = data[data_idx];
                        crafted_data[coord_offset + (k * 2) + 1] = data[(data_idx + 1) % size];
                    }
                }
            }
            
            cmsHPROFILE hNamedColor = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hNamedColor) {
                void* namedColorTag = cmsReadTag(hNamedColor, cmsSigNamedColorTag);
                cmsCloseProfile(hNamedColor);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Named color tag with extreme values
    if (size >= 512) {
        uint8_t *extreme_data = malloc(size);
        if (extreme_data) {
            memcpy(extreme_data, data, size);
            
            // Basic header
            extreme_data[0] = (size >> 24) & 0xFF;
            extreme_data[1] = (size >> 16) & 0xFF;
            extreme_data[2] = (size >> 8) & 0xFF;
            extreme_data[3] = size & 0xFF;
            
            memcpy(extreme_data + 12, "mntr", 4);
            memcpy(extreme_data + 16, "RGB ", 4);
            memcpy(extreme_data + 20, "XYZ ", 4);
            
            // One tag
            extreme_data[128] = 0; extreme_data[129] = 0;
            extreme_data[130] = 0; extreme_data[131] = 1;
            
            memcpy(extreme_data + 132, "ncol", 4);
            extreme_data[136] = 0; extreme_data[137] = 0;
            extreme_data[138] = 0; extreme_data[139] = 200; // Offset
            
            uint32_t tag_size = size - 200 - 50;
            if (tag_size > size) tag_size = 100;
            extreme_data[140] = (tag_size >> 24) & 0xFF;
            extreme_data[141] = (tag_size >> 16) & 0xFF;
            extreme_data[142] = (tag_size >> 8) & 0xFF;
            extreme_data[143] = tag_size & 0xFF;
            
            // Extreme named color data
            if (size >= 300) {
                memcpy(extreme_data + 200, "ncol", 4);
                extreme_data[204] = 0; extreme_data[205] = 0;
                extreme_data[206] = 0; extreme_data[207] = 0;
                
                // Vendor flag
                extreme_data[208] = 0xFF; extreme_data[209] = 0xFF;
                extreme_data[210] = 0xFF; extreme_data[211] = 0xFF;
                
                // Extreme color count (test boundary conditions)
                uint32_t extremeCount = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
                if (extremeCount == 0) extremeCount = 1; // At least one
                if (extremeCount > 1000) extremeCount = 1000; // Reasonable upper limit
                
                extreme_data[212] = (extremeCount >> 24) & 0xFF;
                extreme_data[213] = (extremeCount >> 16) & 0xFF;
                extreme_data[214] = (extremeCount >> 8) & 0xFF;
                extreme_data[215] = extremeCount & 0xFF;
                
                // Extreme device coordinate count
                uint32_t extremeDeviceCoords = (data[4] % 16) + 1; // 1-16
                extreme_data[216] = (extremeDeviceCoords >> 24) & 0xFF;
                extreme_data[217] = (extremeDeviceCoords >> 16) & 0xFF;
                extreme_data[218] = (extremeDeviceCoords >> 8) & 0xFF;
                extreme_data[219] = extremeDeviceCoords & 0xFF;
                
                // Test with malformed prefix/suffix
                memset(extreme_data + 220, 0xFF, 32); // Non-null-terminated prefix
                memset(extreme_data + 252, data[5], 32); // Repeated character suffix
                
                // Add minimal entry data
                if (size > 284) {
                    size_t remaining = size - 284;
                    size_t entry_size = 32 + (extremeDeviceCoords * 2);
                    uint32_t actual_entries = remaining / entry_size;
                    if (actual_entries > extremeCount) actual_entries = extremeCount;
                    
                    for (uint32_t i = 0; i < actual_entries; i++) {
                        size_t entry_offset = 284 + (i * entry_size);
                        
                        // Test various name patterns
                        switch (i % 4) {
                            case 0: // Normal name
                                snprintf((char*)(extreme_data + entry_offset), 32, "Color%u", i);
                                break;
                            case 1: // Empty name
                                extreme_data[entry_offset] = 0;
                                break;
                            case 2: // Non-null-terminated name
                                memset(extreme_data + entry_offset, 'A' + (i % 26), 32);
                                break;
                            case 3: // Fuzz data name
                                for (size_t j = 0; j < 32 && entry_offset + j < size; j++) {
                                    extreme_data[entry_offset + j] = data[(i + j + 100) % size];
                                }
                                break;
                        }
                        
                        // Device coordinates with extreme values
                        size_t coord_start = entry_offset + 32;
                        for (uint32_t k = 0; k < extremeDeviceCoords && coord_start + 1 < size; k++) {
                            extreme_data[coord_start + (k * 2)] = 0xFF; // Maximum value
                            extreme_data[coord_start + (k * 2) + 1] = data[(i + k) % size];
                        }
                    }
                }
            }
            
            cmsHPROFILE hExtreme = cmsOpenProfileFromMem(extreme_data, (cmsUInt32Number)size);
            if (hExtreme) {
                void* extremeTag = cmsReadTag(hExtreme, cmsSigNamedColorTag);
                cmsCloseProfile(hExtreme);
            }
            
            free(extreme_data);
        }
    }

    // Test 4: Test zero and negative counts
    if (size >= 300) {
        uint8_t *zero_data = malloc(size);
        if (zero_data) {
            memcpy(zero_data, data, size);
            
            // Basic setup
            zero_data[0] = (size >> 24) & 0xFF;
            zero_data[1] = (size >> 16) & 0xFF;
            zero_data[2] = (size >> 8) & 0xFF;
            zero_data[3] = size & 0xFF;
            
            memcpy(zero_data + 12, "mntr", 4);
            memcpy(zero_data + 16, "RGB ", 4);
            memcpy(zero_data + 20, "XYZ ", 4);
            
            zero_data[128] = 0; zero_data[129] = 0;
            zero_data[130] = 0; zero_data[131] = 1;
            
            memcpy(zero_data + 132, "ncol", 4);
            zero_data[136] = 0; zero_data[137] = 0;
            zero_data[138] = 0; zero_data[139] = 200;
            zero_data[140] = 0; zero_data[141] = 0;
            zero_data[142] = 0; zero_data[143] = 50; // Small size
            
            // Named color with zero count
            if (size >= 250) {
                memcpy(zero_data + 200, "ncol", 4);
                zero_data[204] = 0; zero_data[205] = 0;
                zero_data[206] = 0; zero_data[207] = 0;
                
                zero_data[208] = 0; zero_data[209] = 0;
                zero_data[210] = 0; zero_data[211] = 0; // Vendor flag = 0
                
                zero_data[212] = 0; zero_data[213] = 0;
                zero_data[214] = 0; zero_data[215] = 0; // Color count = 0
                
                zero_data[216] = 0; zero_data[217] = 0;
                zero_data[218] = 0; zero_data[219] = 0; // Device coords = 0
                
                memset(zero_data + 220, 0, 64); // Empty prefix and suffix
            }
            
            cmsHPROFILE hZero = cmsOpenProfileFromMem(zero_data, (cmsUInt32Number)size);
            if (hZero) {
                void* zeroTag = cmsReadTag(hZero, cmsSigNamedColorTag);
                cmsCloseProfile(hZero);
            }
            
            free(zero_data);
        }
    }

    // Test 5: Test corrupted named color entries
    if (size >= 400) {
        uint8_t *corrupt_data = malloc(size);
        if (corrupt_data) {
            memcpy(corrupt_data, data, size);
            
            // Set up profile
            corrupt_data[0] = (size >> 24) & 0xFF;
            corrupt_data[1] = (size >> 16) & 0xFF;
            corrupt_data[2] = (size >> 8) & 0xFF;
            corrupt_data[3] = size & 0xFF;
            
            memcpy(corrupt_data + 12, "mntr", 4);
            memcpy(corrupt_data + 16, "RGB ", 4);
            memcpy(corrupt_data + 20, "XYZ ", 4);
            
            corrupt_data[128] = 0; corrupt_data[129] = 0;
            corrupt_data[130] = 0; corrupt_data[131] = 1;
            
            memcpy(corrupt_data + 132, "ncol", 4);
            corrupt_data[136] = 0; corrupt_data[137] = 0;
            corrupt_data[138] = 0; corrupt_data[139] = 200;
            
            uint32_t tag_size = size - 200 - 50;
            if (tag_size > size) tag_size = 100;
            corrupt_data[140] = (tag_size >> 24) & 0xFF;
            corrupt_data[141] = (tag_size >> 16) & 0xFF;
            corrupt_data[142] = (tag_size >> 8) & 0xFF;
            corrupt_data[143] = tag_size & 0xFF;
            
            if (size >= 350) {
                memcpy(corrupt_data + 200, "ncol", 4);
                corrupt_data[204] = 0; corrupt_data[205] = 0;
                corrupt_data[206] = 0; corrupt_data[207] = 0;
                
                corrupt_data[208] = 0; corrupt_data[209] = 0;
                corrupt_data[210] = 0; corrupt_data[211] = 1; // Vendor flag
                
                // Claim more colors than space allows
                uint32_t claimedColors = 10;
                corrupt_data[212] = 0; corrupt_data[213] = 0;
                corrupt_data[214] = 0; corrupt_data[215] = claimedColors;
                
                corrupt_data[216] = 0; corrupt_data[217] = 0;
                corrupt_data[218] = 0; corrupt_data[219] = 3; // 3 device coordinates
                
                memset(corrupt_data + 220, 'P', 31); corrupt_data[251] = 0; // Prefix
                memset(corrupt_data + 252, 'S', 31); corrupt_data[283] = 0; // Suffix
                
                // Add only partial color entries (testing truncation)
                size_t entries_start = 284;
                size_t available_space = size - entries_start;
                size_t entry_size = 32 + 6; // 32 byte name + 3*2 coordinates
                
                // Fill available space with partial entries
                for (size_t i = 0; i < available_space && entries_start + i < size; i++) {
                    corrupt_data[entries_start + i] = data[i % size];
                }
            }
            
            cmsHPROFILE hCorrupt = cmsOpenProfileFromMem(corrupt_data, (cmsUInt32Number)size);
            if (hCorrupt) {
                void* corruptTag = cmsReadTag(hCorrupt, cmsSigNamedColorTag);
                cmsCloseProfile(hCorrupt);
            }
            
            free(corrupt_data);
        }
    }

    return 0;
}