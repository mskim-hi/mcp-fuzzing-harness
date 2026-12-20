#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test cmsReadTag for comprehensive ICC tag parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Test 1: Comprehensive tag reading from ICC profiles
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        
        // Read all tags to exercise cmsReadTag extensively
        for (cmsInt32Number i = 0; i < tagCount && i < 100; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // This calls cmsReadTag internally, testing all tag type parsers
                void* tagData = cmsReadTag(hProfile, sig);
                
                // Try to read the same tag multiple times to test caching behavior
                void* tagData2 = cmsReadTag(hProfile, sig);
                void* tagData3 = cmsReadTag(hProfile, sig);
                
                // Test linking tags (creates duplicate references)
                if (tagData && i < 50) { // Limit to prevent excessive processing
                    // Try to link this tag to other common signatures
                    cmsLinkTag(hProfile, sig, cmsSigRedColorantTag);
                    cmsLinkTag(hProfile, sig, cmsSigGreenColorantTag);
                    cmsLinkTag(hProfile, sig, cmsSigBlueColorantTag);
                }
            }
        }
        
        // Test reading specific critical tags that commonly cause issues
        void* tagData;
        
        // Color space tags
        tagData = cmsReadTag(hProfile, cmsSigRedColorantTag);
        tagData = cmsReadTag(hProfile, cmsSigGreenColorantTag);
        tagData = cmsReadTag(hProfile, cmsSigBlueColorantTag);
        tagData = cmsReadTag(hProfile, cmsSigWhitePointTag);
        
        // Curve tags
        tagData = cmsReadTag(hProfile, cmsSigRedTRCTag);
        tagData = cmsReadTag(hProfile, cmsSigGreenTRCTag);
        tagData = cmsReadTag(hProfile, cmsSigBlueTRCTag);
        tagData = cmsReadTag(hProfile, cmsSigGrayTRCTag);
        
        // LUT tags
        tagData = cmsReadTag(hProfile, cmsSigAToB0Tag);
        tagData = cmsReadTag(hProfile, cmsSigAToB1Tag);
        tagData = cmsReadTag(hProfile, cmsSigAToB2Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToA0Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToA1Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToA2Tag);
        
        // Text and MLU tags
        tagData = cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        tagData = cmsReadTag(hProfile, cmsSigCopyrightTag);
        tagData = cmsReadTag(hProfile, cmsSigDeviceMfgDescTag);
        tagData = cmsReadTag(hProfile, cmsSigDeviceModelDescTag);
        
        // Measurement and calibration tags
        tagData = cmsReadTag(hProfile, cmsSigMeasurementTag);
        tagData = cmsReadTag(hProfile, cmsSigTechnologyTag);
        tagData = cmsReadTag(hProfile, cmsSigViewingCondDescTag);
        tagData = cmsReadTag(hProfile, cmsSigViewingConditionsTag);
        
        // Named color tags
        tagData = cmsReadTag(hProfile, cmsSigNamedColorTag);
        tagData = cmsReadTag(hProfile, cmsSigNamedColor2Tag);
        tagData = cmsReadTag(hProfile, cmsSigColorantTableTag);
        tagData = cmsReadTag(hProfile, cmsSigColorantTableOutTag);
        
        // Pipeline tags (new multiProcessElement format)
        tagData = cmsReadTag(hProfile, cmsSigDToB0Tag);
        tagData = cmsReadTag(hProfile, cmsSigDToB1Tag);
        tagData = cmsReadTag(hProfile, cmsSigDToB2Tag);
        tagData = cmsReadTag(hProfile, cmsSigDToB3Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToD0Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToD1Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToD2Tag);
        tagData = cmsReadTag(hProfile, cmsSigBToD3Tag);
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic ICC profiles with malformed tag data
    if (size >= 1024) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create a basic ICC profile structure
            if (size >= 128) {
                // Set profile size
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                // Set device class and color space
                memcpy(crafted_data + 12, "mntr", 4); // Display
                memcpy(crafted_data + 16, "RGB ", 4); // RGB
                memcpy(crafted_data + 20, "XYZ ", 4); // XYZ PCS
                
                // Add tag table with various tag types
                if (size >= 200) {
                    // Set tag count to 3
                    crafted_data[128] = 0;
                    crafted_data[129] = 0;
                    crafted_data[130] = 0;
                    crafted_data[131] = 3;
                    
                    // Tag 1: Red colorant (XYZ type)
                    memcpy(crafted_data + 132, "rXYZ", 4); // Tag signature
                    crafted_data[136] = 0; crafted_data[137] = 0; // Offset high
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset low
                    crafted_data[140] = 0; crafted_data[141] = 0; // Size high
                    crafted_data[142] = 0; crafted_data[143] = 20; // Size low
                    
                    // Tag 2: Description (MLU type) - complex text parsing
                    memcpy(crafted_data + 144, "desc", 4);
                    crafted_data[148] = 0; crafted_data[149] = 0;
                    crafted_data[150] = 0; crafted_data[151] = 220;
                    crafted_data[152] = 0; crafted_data[153] = 0;
                    crafted_data[154] = 0; crafted_data[155] = 100;
                    
                    // Tag 3: A2B0 (LUT type) - complex parsing
                    memcpy(crafted_data + 156, "A2B0", 4);
                    crafted_data[160] = 0; crafted_data[161] = 0;
                    crafted_data[162] = 0; crafted_data[163] = 320;
                    crafted_data[164] = (size - 320) >> 24;
                    crafted_data[165] = (size - 320) >> 16;
                    crafted_data[166] = (size - 320) >> 8;
                    crafted_data[167] = (size - 320) & 0xFF;
                    
                    // Add XYZ tag data at offset 200
                    if (size > 220) {
                        memcpy(crafted_data + 200, "XYZ ", 4);
                        // Add some XYZ values
                        for (int i = 0; i < 12 && 208 + i < size; i++) {
                            crafted_data[208 + i] = data[i % size];
                        }
                    }
                    
                    // Add MLU tag data at offset 220
                    if (size > 320) {
                        memcpy(crafted_data + 220, "mluc", 4);
                        // Add number of records
                        crafted_data[228] = 0; crafted_data[229] = 0;
                        crafted_data[230] = 0; crafted_data[231] = 1;
                        // Add record size
                        crafted_data[232] = 0; crafted_data[233] = 0;
                        crafted_data[234] = 0; crafted_data[235] = 12;
                    }
                    
                    // Add LUT tag data at offset 320
                    if (size > 350) {
                        memcpy(crafted_data + 320, "mft1", 4); // LUT8 type
                        crafted_data[324] = 0; crafted_data[325] = 0;
                        crafted_data[326] = 0; crafted_data[327] = 0;
                        crafted_data[328] = 3; // Input channels
                        crafted_data[329] = 3; // Output channels
                        crafted_data[330] = 16; // CLUT points
                        crafted_data[331] = 0;
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                // Try to read each tag
                void* tag1 = cmsReadTag(hCrafted, cmsSigRedColorantTag);
                void* tag2 = cmsReadTag(hCrafted, cmsSigProfileDescriptionTag);
                void* tag3 = cmsReadTag(hCrafted, cmsSigAToB0Tag);
                
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Test tag corruption scenarios
    if (size >= 256) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for tag table and corrupt individual tag entries
            for (size_t i = 128; i < size - 12; i += 12) { // Tag entries are 12 bytes
                if (i + 12 <= size) {
                    uint32_t original_offset = (modified_data[i+4] << 24) |
                                              (modified_data[i+5] << 16) |
                                              (modified_data[i+6] << 8) |
                                              modified_data[i+7];
                    uint32_t original_size = (modified_data[i+8] << 24) |
                                           (modified_data[i+9] << 16) |
                                           (modified_data[i+10] << 8) |
                                           modified_data[i+11];
                    
                    // Test 1: Corrupt tag offset to point outside profile
                    modified_data[i+4] = 0xFF;
                    modified_data[i+5] = 0xFF;
                    modified_data[i+6] = 0xFF;
                    modified_data[i+7] = 0xFF;
                    cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                    if (hMod1) {
                        // Try to read the corrupted tag
                        cmsTagSignature sig = (modified_data[i] << 24) |
                                            (modified_data[i+1] << 16) |
                                            (modified_data[i+2] << 8) |
                                            modified_data[i+3];
                        void* badTag = cmsReadTag(hMod1, sig);
                        cmsCloseProfile(hMod1);
                    }
                    
                    // Restore original offset
                    modified_data[i+4] = (original_offset >> 24) & 0xFF;
                    modified_data[i+5] = (original_offset >> 16) & 0xFF;
                    modified_data[i+6] = (original_offset >> 8) & 0xFF;
                    modified_data[i+7] = original_offset & 0xFF;
                    
                    // Test 2: Corrupt tag size to be extremely large
                    modified_data[i+8] = 0x7F;
                    modified_data[i+9] = 0xFF;
                    modified_data[i+10] = 0xFF;
                    modified_data[i+11] = 0xFF;
                    cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                    if (hMod2) {
                        cmsTagSignature sig = (modified_data[i] << 24) |
                                            (modified_data[i+1] << 16) |
                                            (modified_data[i+2] << 8) |
                                            modified_data[i+3];
                        void* bigTag = cmsReadTag(hMod2, sig);
                        cmsCloseProfile(hMod2);
                    }
                    
                    // Restore original size
                    modified_data[i+8] = (original_size >> 24) & 0xFF;
                    modified_data[i+9] = (original_size >> 16) & 0xFF;
                    modified_data[i+10] = (original_size >> 8) & 0xFF;
                    modified_data[i+11] = original_size & 0xFF;
                    
                    break; // Only test first tag entry to avoid excessive processing
                }
            }
            
            free(modified_data);
        }
    }

    return 0;
}