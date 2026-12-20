#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_UInt32_Read for integer array parsing and allocation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger UInt32 array parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        
        // Read all tags to find UInt32 arrays
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // Tags that commonly contain UInt32 arrays
            if (sig == cmsSigColorantTableTag || sig == cmsSigColorantTableOutTag ||
                sig == cmsSigNamedColor2Tag || sig == cmsSigProfileSequenceDescTag ||
                sig == cmsSigDeviceSettingsTag || sig == cmsSigLuminanceTag ||
                sig == cmsSigMeasurementTag || sig == cmsSigViewingConditionsTag ||
                sig == cmsSigTechnologyTag || sig == cmsSigPerceptualRenderingIntentGamutTag ||
                sig == cmsSigSaturationRenderingIntentGamutTag || sig == cmsSigMediaWhitePointTag ||
                sig == cmsSigChromaticAdaptationTag || sig == cmsSigRedColorantTag ||
                sig == cmsSigGreenColorantTag || sig == cmsSigBlueColorantTag ||
                sig == cmsSigWhitePointTag) {
                
                // Reading these tags may trigger Type_UInt32_Read
                void* tagData = cmsReadTag(hProfile, sig);
                
                // Try to read the same tag multiple times to stress the parser
                void* tagData2 = cmsReadTag(hProfile, sig);
                void* tagData3 = cmsReadTag(hProfile, sig);
            }
        }
        
        // Test specific tags that definitely use UInt32 arrays
        void* whitePoint = cmsReadTag(hProfile, cmsSigWhitePointTag);
        void* redColorant = cmsReadTag(hProfile, cmsSigRedColorantTag);
        void* greenColorant = cmsReadTag(hProfile, cmsSigGreenColorantTag);
        void* blueColorant = cmsReadTag(hProfile, cmsSigBlueColorantTag);
        void* measurement = cmsReadTag(hProfile, cmsSigMeasurementTag);
        void* viewingConditions = cmsReadTag(hProfile, cmsSigViewingConditionsTag);
        void* luminance = cmsReadTag(hProfile, cmsSigLuminanceTag);
        void* colorantTable = cmsReadTag(hProfile, cmsSigColorantTableTag);
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic UInt32 array data to test edge cases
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
                
                // Set device class and color spaces
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // Add tag table with UInt32 array tags
                if (size >= 200) {
                    // Set tag count to 3
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 3;
                    
                    // Tag 1: White point (XYZ data - 3 UInt32 values)
                    memcpy(crafted_data + 132, "wtpt", 4);
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = 0; crafted_data[141] = 0;
                    crafted_data[142] = 0; crafted_data[143] = 20; // Size (4+4+4+8=20)
                    
                    // Tag 2: Measurement tag (complex structure with UInt32s)
                    memcpy(crafted_data + 144, "meas", 4);
                    crafted_data[148] = 0; crafted_data[149] = 0;
                    crafted_data[150] = 0; crafted_data[151] = 220; // Offset
                    crafted_data[152] = 0; crafted_data[153] = 0;
                    crafted_data[154] = 0; crafted_data[155] = 36; // Size
                    
                    // Tag 3: Colorant table (array of UInt32 values)
                    memcpy(crafted_data + 156, "clrt", 4);
                    crafted_data[160] = 0; crafted_data[161] = 0;
                    crafted_data[162] = 0; crafted_data[163] = 0; // Offset (calculate)
                    crafted_data[164] = (size - 256) >> 24;
                    crafted_data[165] = (size - 256) >> 16;
                    crafted_data[166] = (size - 256) >> 8;
                    crafted_data[167] = (size - 256) & 0xFF; // Rest of file
                    
                    // Create XYZ data at offset 200
                    if (size > 220) {
                        memcpy(crafted_data + 200, "XYZ ", 4); // Type signature
                        crafted_data[204] = 0; crafted_data[205] = 0;
                        crafted_data[206] = 0; crafted_data[207] = 0; // Reserved
                        
                        // Add extreme XYZ values (3 x 4 bytes each)
                        // X value - max positive
                        crafted_data[208] = 0x7F; crafted_data[209] = 0xFF;
                        crafted_data[210] = 0xFF; crafted_data[211] = 0xFF;
                        // Y value - max negative
                        crafted_data[212] = 0x80; crafted_data[213] = 0x00;
                        crafted_data[214] = 0x00; crafted_data[215] = 0x00;
                        // Z value - large value
                        crafted_data[216] = 0x40; crafted_data[217] = 0x00;
                        crafted_data[218] = 0x00; crafted_data[219] = 0x00;
                    }
                    
                    // Create measurement data at offset 220
                    if (size > 256) {
                        memcpy(crafted_data + 220, "meas", 4); // Type signature
                        crafted_data[224] = 0; crafted_data[225] = 0;
                        crafted_data[226] = 0; crafted_data[227] = 0; // Reserved
                        
                        // Standard observer (4 bytes)
                        crafted_data[228] = 0xFF; crafted_data[229] = 0xFF;
                        crafted_data[230] = 0xFF; crafted_data[231] = 0xFF;
                        
                        // Measurement backing XYZ (12 bytes - 3 x 4)
                        for (int j = 0; j < 12; j++) {
                            crafted_data[232 + j] = 0xFF; // Max values
                        }
                        
                        // Geometry and flare (8 bytes)
                        for (int j = 0; j < 8; j++) {
                            crafted_data[244 + j] = data[j % size];
                        }
                        
                        // Illuminant type (4 bytes)
                        crafted_data[252] = 0x00; crafted_data[253] = 0x00;
                        crafted_data[254] = 0x00; crafted_data[255] = 0x02; // D65
                    }
                    
                    // Set colorant table offset to point to remaining data
                    if (size > 256) {
                        crafted_data[160] = 1; // Offset high bytes
                        crafted_data[161] = 0;
                        crafted_data[162] = 0;
                        crafted_data[163] = 0; // Offset = 256
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* wtpt = cmsReadTag(hCrafted, cmsSigWhitePointTag);
                void* meas = cmsReadTag(hCrafted, cmsSigMeasurementTag);
                void* clrt = cmsReadTag(hCrafted, cmsSigColorantTableTag);
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt UInt32 array tags to test bounds checking
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for various UInt32 array type signatures
            const char* uint32_sigs[] = {"XYZ ", "meas", "view", "lumi", "clrt", NULL};
            
            for (int sig_idx = 0; uint32_sigs[sig_idx] != NULL; sig_idx++) {
                const char* sig = uint32_sigs[sig_idx];
                
                for (size_t i = 0; i < size - 8; i++) {
                    if (memcmp(modified_data + i, sig, 4) == 0) {
                        // Found a UInt32 array type signature
                        
                        // Test 1: For colorant table, corrupt the count field
                        if (strcmp(sig, "clrt") == 0 && i + 12 < size) {
                            memcpy(modified_data, data, size);
                            
                            // Corrupt colorant count (bytes 8-11)
                            modified_data[i+8] = 0xFF;  // Very large count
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
                            modified_data[i+10] = 0x10;
                            modified_data[i+11] = 0x00; // 4096 colorants
                            cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod3) cmsCloseProfile(hMod3);
                        }
                        
                        // Test 2: For XYZ data, corrupt the values
                        if (strcmp(sig, "XYZ ") == 0 && i + 20 < size) {
                            memcpy(modified_data, data, size);
                            
                            // Set extreme XYZ values
                            for (int xyz = 0; xyz < 3; xyz++) {
                                modified_data[i+8+xyz*4] = 0x7F; // Max positive s15Fixed16
                                modified_data[i+9+xyz*4] = 0xFF;
                                modified_data[i+10+xyz*4] = 0xFF;
                                modified_data[i+11+xyz*4] = 0xFF;
                            }
                            cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod4) cmsCloseProfile(hMod4);
                            
                            // Set extreme negative values
                            memcpy(modified_data, data, size);
                            for (int xyz = 0; xyz < 3; xyz++) {
                                modified_data[i+8+xyz*4] = 0x80; // Max negative s15Fixed16
                                modified_data[i+9+xyz*4] = 0x00;
                                modified_data[i+10+xyz*4] = 0x00;
                                modified_data[i+11+xyz*4] = 0x01;
                            }
                            cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod5) cmsCloseProfile(hMod5);
                        }
                        
                        // Test 3: For measurement tag, corrupt structure fields
                        if (strcmp(sig, "meas") == 0 && i + 36 < size) {
                            memcpy(modified_data, data, size);
                            
                            // Corrupt standard observer field
                            modified_data[i+8] = 0xFF;
                            modified_data[i+9] = 0xFF;
                            modified_data[i+10] = 0xFF;
                            modified_data[i+11] = 0xFF;
                            cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod6) cmsCloseProfile(hMod6);
                            
                            // Corrupt backing XYZ values (12 bytes starting at offset 12)
                            memcpy(modified_data, data, size);
                            for (int xyz = 0; xyz < 12; xyz++) {
                                modified_data[i+12+xyz] = 0xFF;
                            }
                            cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod7) cmsCloseProfile(hMod7);
                            
                            // Corrupt geometry and illuminant fields
                            memcpy(modified_data, data, size);
                            for (int field = 0; field < 12; field++) { // Last 12 bytes
                                modified_data[i+24+field] = data[field % size];
                            }
                            cmsHPROFILE hMod8 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod8) cmsCloseProfile(hMod8);
                        }
                        
                        break; // Only test first occurrence of each signature
                    }
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create profiles that stress UInt32 array allocation
    if (size >= 32) {
        // Test creation of colorant tables with varying sizes
        cmsHPROFILE hTestProfile = cmsCreateProfilePlaceholder(NULL);
        if (hTestProfile) {
            // Extract colorant count from fuzz data
            cmsUInt32Number colorantCount = (data[0] % 16) + 1; // 1-16 colorants
            
            // Create colorant table
            cmsNAMEDCOLORLIST* colorantList = cmsAllocNamedColorList(NULL, colorantCount, 3, "", "");
            if (colorantList) {
                // Fill with fuzz data
                for (cmsUInt32Number i = 0; i < colorantCount && i * 16 < size; i++) {
                    char colorName[32];
                    snprintf(colorName, sizeof(colorName), "Color_%u", i);
                    
                    cmsUInt16Number deviceValues[16] = {0};
                    cmsUInt16Number pcsValues[3] = {0};
                    
                    // Fill values with fuzz data
                    for (int j = 0; j < 3 && i * 16 + j * 2 < size; j++) {
                        pcsValues[j] = (data[i * 16 + j * 2] << 8) | data[i * 16 + j * 2 + 1];
                    }
                    
                    cmsAppendNamedColor(colorantList, colorName, deviceValues, pcsValues);
                }
                
                // Write to profile
                cmsWriteTag(hTestProfile, cmsSigNamedColor2Tag, colorantList);
                
                // Try to read it back
                void* readBack = cmsReadTag(hTestProfile, cmsSigNamedColor2Tag);
                
                cmsFreeNamedColorList(colorantList);
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    return 0;
}