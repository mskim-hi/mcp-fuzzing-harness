#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_ColorantTable_Read for colorant table parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger colorant table parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that contain colorant table data
        void* colorantTable = cmsReadTag(hProfile, cmsSigColorantTableTag);
        void* colorantTableOut = cmsReadTag(hProfile, cmsSigColorantTableOutTag);
        
        // These tags also may contain colorant information
        void* namedColor2 = cmsReadTag(hProfile, cmsSigNamedColor2Tag);
        void* namedColor = cmsReadTag(hProfile, cmsSigNamedColorTag);
        
        // Test reading all tags to find potential colorant tables
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // Focus on tags that might contain colorant table structures
            if (sig == cmsSigColorantTableTag || sig == cmsSigColorantTableOutTag ||
                sig == cmsSigNamedColor2Tag || sig == cmsSigNamedColorTag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                // Reading triggers Type_ColorantTable_Read if it's a colorant table
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic colorant table data
    if (size >= 256) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create basic ICC profile header
            if (size >= 128) {
                // Set profile size
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                // Set device class and color spaces (CMYK for colorant tables)
                memcpy(crafted_data + 12, "prtr", 4); // Printer
                memcpy(crafted_data + 16, "CMYK", 4); // CMYK
                memcpy(crafted_data + 20, "XYZ ", 4); // XYZ PCS
                
                // Add tag table with colorant table
                if (size >= 200) {
                    // Set tag count to 1
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 1;
                    
                    // Add colorant table tag entry
                    memcpy(crafted_data + 132, "clrt", 4); // Colorant table signature
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = (size - 200) >> 24;
                    crafted_data[141] = (size - 200) >> 16;
                    crafted_data[142] = (size - 200) >> 8;
                    crafted_data[143] = (size - 200) & 0xFF; // Size
                    
                    // Create colorant table data at offset 200
                    if (size > 220) {
                        memcpy(crafted_data + 200, "clrt", 4); // Type signature
                        crafted_data[204] = 0; crafted_data[205] = 0;
                        crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                        
                        // Set colorant count - extract from fuzz data
                        uint32_t colorant_count = (data[0] % 16) + 1; // 1-16 colorants
                        crafted_data[208] = (colorant_count >> 24) & 0xFF;
                        crafted_data[209] = (colorant_count >> 16) & 0xFF;
                        crafted_data[210] = (colorant_count >> 8) & 0xFF;
                        crafted_data[211] = colorant_count & 0xFF;
                        
                        // Add colorant entries (32 bytes each: name + PCS values)
                        size_t offset = 212;
                        for (uint32_t i = 0; i < colorant_count && offset + 32 <= size; i++) {
                            // Colorant name (32 bytes, null-terminated)
                            snprintf((char*)crafted_data + offset, 32, "Colorant_%u", i);
                            offset += 32;
                            
                            // PCS values (6 bytes - 3 x 2 byte values)
                            if (offset + 6 <= size) {
                                for (int j = 0; j < 6 && (i * 6 + j) < size; j++) {
                                    crafted_data[offset + j] = data[(i * 6 + j) % size];
                                }
                                offset += 6;
                            }
                        }
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* clrt = cmsReadTag(hCrafted, cmsSigColorantTableTag);
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt colorant table structures to test bounds checking
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for colorant table type signatures
            for (size_t i = 0; i < size - 12; i++) {
                if (modified_data[i] == 'c' && modified_data[i+1] == 'l' &&
                    modified_data[i+2] == 'r' && modified_data[i+3] == 't') {
                    
                    // Found colorant table, test corruptions
                    if (i + 12 < size) {
                        // Test 1: Corrupt colorant count (bytes 8-11)
                        uint32_t original_count = (modified_data[i+8] << 24) |
                                                (modified_data[i+9] << 16) |
                                                (modified_data[i+10] << 8) |
                                                modified_data[i+11];
                        
                        // Test with extremely large count
                        modified_data[i+8] = 0xFF;
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test with zero count
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                        
                        // Test with moderate large count  
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x01;
                        modified_data[i+11] = 0x00; // 256 colorants
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test 2: Corrupt colorant names if there's space
                        if (i + 50 < size && original_count > 0) {
                            memcpy(modified_data, data, size);
                            
                            // Fill first colorant name with extreme characters
                            for (int j = 0; j < 32 && i + 12 + j < size; j++) {
                                if (j == 31) {
                                    modified_data[i+12+j] = '\0'; // Ensure null termination
                                } else {
                                    modified_data[i+12+j] = 0xFF; // Non-ASCII characters
                                }
                            }
                            cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod4) cmsCloseProfile(hMod4);
                            
                            // Test with missing null termination
                            memcpy(modified_data, data, size);
                            for (int j = 0; j < 32 && i + 12 + j < size; j++) {
                                modified_data[i+12+j] = 'A'; // All non-null
                            }
                            cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod5) cmsCloseProfile(hMod5);
                        }
                        
                        // Test 3: Corrupt PCS values
                        if (i + 80 < size && original_count > 0) {
                            memcpy(modified_data, data, size);
                            
                            // Set extreme PCS values for first colorant
                            size_t pcs_offset = i + 12 + 32; // After name
                            for (int j = 0; j < 6 && pcs_offset + j < size; j++) {
                                modified_data[pcs_offset + j] = 0xFF;
                            }
                            cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod6) cmsCloseProfile(hMod6);
                        }
                    }
                    
                    break; // Only test first colorant table found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create colorant tables programmatically with extreme values
    if (size >= 32) {
        cmsHPROFILE hTestProfile = cmsCreateProfilePlaceholder(NULL);
        if (hTestProfile) {
            // Extract number of colorants from fuzz data
            cmsUInt32Number numColorants = (data[0] % 64) + 1; // 1-64 colorants
            
            // Create colorant table
            cmsNAMEDCOLORLIST* colorantList = cmsAllocNamedColorList(NULL, numColorants, 4, "", "");
            if (colorantList) {
                // Fill with fuzz data
                for (cmsUInt32Number i = 0; i < numColorants && i * 16 < size; i++) {
                    char colorName[64];
                    
                    // Create colorant name from fuzz data
                    size_t nameLen = (data[(i * 2) % size] % 30) + 1; // 1-30 chars
                    for (size_t j = 0; j < nameLen && j < 63; j++) {
                        char c = data[(i * 16 + j) % size];
                        // Ensure printable ASCII
                        if (c < 32 || c > 126) c = 'A';
                        colorName[j] = c;
                    }
                    colorName[nameLen] = '\0';
                    
                    // Device values (CMYK)
                    cmsUInt16Number deviceValues[16];
                    for (int j = 0; j < 4 && i * 16 + j * 2 + 1 < size; j++) {
                        deviceValues[j] = (data[i * 16 + j * 2] << 8) | data[i * 16 + j * 2 + 1];
                    }
                    
                    // PCS values (Lab)
                    cmsUInt16Number pcsValues[3];
                    for (int j = 0; j < 3 && i * 16 + 8 + j * 2 + 1 < size; j++) {
                        pcsValues[j] = (data[i * 16 + 8 + j * 2] << 8) | data[i * 16 + 8 + j * 2 + 1];
                    }
                    
                    cmsAppendNamedColor(colorantList, colorName, deviceValues, pcsValues);
                }
                
                // Write colorant table to profile
                cmsWriteTag(hTestProfile, cmsSigColorantTableTag, colorantList);
                
                // Try to read it back to trigger parsing
                void* readBack = cmsReadTag(hTestProfile, cmsSigColorantTableTag);
                
                // Test colorant list operations
                if (readBack) {
                    cmsNAMEDCOLORLIST* list = (cmsNAMEDCOLORLIST*)readBack;
                    
                    // Test accessing colorants
                    cmsUInt32Number count = cmsNamedColorCount(list);
                    for (cmsUInt32Number i = 0; i < count && i < 10; i++) {
                        char name[256];
                        cmsUInt16Number deviceValues[16];
                        cmsUInt16Number pcsValues[3];
                        
                        cmsNamedColorInfo(list, i, name, NULL, NULL, deviceValues, pcsValues);
                    }
                }
                
                cmsFreeNamedColorList(colorantList);
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    // Test 5: Test named color structures
    if (size >= 64) {
        uint8_t *nc_data = malloc(size);
        if (nc_data) {
            memcpy(nc_data, data, size);
            
            // Create profile with named color tag
            if (size >= 200) {
                // Basic header setup
                nc_data[0] = (size >> 24) & 0xFF;
                nc_data[1] = (size >> 16) & 0xFF; 
                nc_data[2] = (size >> 8) & 0xFF;
                nc_data[3] = size & 0xFF;
                
                memcpy(nc_data + 12, "mntr", 4);
                memcpy(nc_data + 16, "RGB ", 4);
                memcpy(nc_data + 20, "XYZ ", 4);
                
                // Tag table for named color 2
                nc_data[128] = 0; nc_data[129] = 0;
                nc_data[130] = 0; nc_data[131] = 1;
                
                memcpy(nc_data + 132, "ncl2", 4); // Named color 2
                nc_data[136] = 0; nc_data[137] = 0;
                nc_data[138] = 0; nc_data[139] = 200;
                nc_data[140] = (size - 200) >> 24;
                nc_data[141] = (size - 200) >> 16;
                nc_data[142] = (size - 200) >> 8;
                nc_data[143] = (size - 200) & 0xFF;
                
                // Named color 2 data at offset 200
                if (size > 250) {
                    memcpy(nc_data + 200, "ncl2", 4);
                    nc_data[204] = 0; nc_data[205] = 0;
                    nc_data[206] = 0; nc_data[207] = 0;
                    
                    // Vendor specific flag (4 bytes)
                    nc_data[208] = data[0 % size];
                    nc_data[209] = data[1 % size];
                    nc_data[210] = data[2 % size];
                    nc_data[211] = data[3 % size];
                    
                    // Color count
                    uint32_t color_count = (data[4] % 32) + 1; // 1-32 colors
                    nc_data[212] = (color_count >> 24) & 0xFF;
                    nc_data[213] = (color_count >> 16) & 0xFF;
                    nc_data[214] = (color_count >> 8) & 0xFF;
                    nc_data[215] = color_count & 0xFF;
                    
                    // Device coordinate count
                    uint32_t device_coords = data[5] % 16; // 0-15 device coords
                    nc_data[216] = (device_coords >> 24) & 0xFF;
                    nc_data[217] = (device_coords >> 16) & 0xFF;
                    nc_data[218] = (device_coords >> 8) & 0xFF;
                    nc_data[219] = device_coords & 0xFF;
                    
                    // Prefix and suffix (32 bytes each)
                    if (size > 284) {
                        strncpy((char*)nc_data + 220, "Prefix_", 32);
                        strncpy((char*)nc_data + 252, "Suffix_", 32);
                        
                        // Add color entries if space allows
                        size_t entry_offset = 284;
                        size_t entry_size = 32 + 6 + device_coords * 2; // name + PCS + device
                        
                        for (uint32_t i = 0; i < color_count && entry_offset + entry_size <= size; i++) {
                            // Color name
                            snprintf((char*)nc_data + entry_offset, 32, "Color_%u", i);
                            entry_offset += 32;
                            
                            // PCS coordinates (6 bytes)
                            for (int j = 0; j < 6 && entry_offset < size; j++) {
                                nc_data[entry_offset++] = data[(i * 6 + j) % size];
                            }
                            
                            // Device coordinates
                            for (uint32_t j = 0; j < device_coords * 2 && entry_offset < size; j++) {
                                nc_data[entry_offset++] = data[(i * 16 + j) % size];
                            }
                        }
                    }
                }
            }
            
            cmsHPROFILE hNC = cmsOpenProfileFromMem(nc_data, (cmsUInt32Number)size);
            if (hNC) {
                void* ncl2 = cmsReadTag(hNC, cmsSigNamedColor2Tag);
                cmsCloseProfile(hNC);
            }
            
            free(nc_data);
        }
    }

    return 0;
}