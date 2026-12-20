#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test cmsWriteTag and cmsSaveProfileToMem for serialization vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Create profile and write various tag types with fuzzed data
    cmsHPROFILE hProfile = cmsCreateRGBProfile(NULL, NULL, NULL);
    if (hProfile) {
        // Test writing different tag types with fuzzed data
        
        // Test 1.1: Write XYZ tag (simple data structure)
        if (size >= 12) {
            cmsCIEXYZ xyz;
            memcpy(&xyz, data, sizeof(xyz));
            
            // Normalize to reasonable values to avoid immediate rejection
            xyz.X = (xyz.X < 0) ? 0.0 : (xyz.X > 2.0 ? 2.0 : xyz.X);
            xyz.Y = (xyz.Y < 0) ? 0.0 : (xyz.Y > 2.0 ? 2.0 : xyz.Y);
            xyz.Z = (xyz.Z < 0) ? 0.0 : (xyz.Z > 2.0 ? 2.0 : xyz.Z);
            
            cmsWriteTag(hProfile, cmsSigWhitePointTag, &xyz);
            cmsWriteTag(hProfile, cmsSigRedColorantTag, &xyz);
            cmsWriteTag(hProfile, cmsSigGreenColorantTag, &xyz);
            cmsWriteTag(hProfile, cmsSigBlueColorantTag, &xyz);
        }
        
        // Test 1.2: Write text tag with various string patterns
        if (size >= 32) {
            char text_buffer[256];
            size_t text_len = (size - 32 > 200) ? 200 : size - 32;
            
            // Copy fuzz data as text, ensuring null termination
            memcpy(text_buffer, data + 32, text_len);
            text_buffer[text_len] = '\0';
            
            // Test various text encodings and special characters
            cmsWriteTag(hProfile, cmsSigProfileDescriptionTag, text_buffer);
            cmsWriteTag(hProfile, cmsSigCopyrightTag, text_buffer);
            cmsWriteTag(hProfile, cmsSigDeviceMfgDescTag, text_buffer);
        }
        
        // Test 1.3: Write MLU (Multi-Localized Unicode) tag
        cmsMLU* mlu = cmsMLUalloc(NULL, 1);
        if (mlu) {
            if (size >= 64) {
                // Convert fuzz data to wide string
                wchar_t wide_text[100];
                size_t mlu_len = (size - 64 > 50) ? 50 : size - 64;
                
                for (size_t i = 0; i < mlu_len; i++) {
                    wide_text[i] = (wchar_t)data[i + 64];
                }
                wide_text[mlu_len] = L'\0';
                
                // Test various language/country combinations
                cmsMLUsetWide(mlu, "en", "US", wide_text);
                cmsMLUsetWide(mlu, "fr", "FR", wide_text);
                
                cmsWriteTag(hProfile, cmsSigProfileDescriptionTag, mlu);
            }
            cmsMLUfree(mlu);
        }
        
        // Test 1.4: Write LUT tag with fuzzed data
        if (size >= 128) {
            cmsToneCurve* curve = cmsBuildGamma(NULL, 2.2);
            if (curve) {
                cmsToneCurve* curves[3] = {curve, curve, curve};
                cmsHPROFILE hLUT = cmsCreateLinearizationDeviceLink(cmsSigRgbData, curves);
                if (hLUT) {
                    // Get the LUT tag from the linearization profile
                    void* lutTag = cmsReadTag(hLUT, cmsSigAToB0Tag);
                    if (lutTag) {
                        // Write the LUT tag to our test profile
                        cmsWriteTag(hProfile, cmsSigAToB0Tag, lutTag);
                        cmsWriteTag(hProfile, cmsSigBToA0Tag, lutTag);
                    }
                    cmsCloseProfile(hLUT);
                }
                cmsFreeToneCurve(curve);
            }
        }
        
        // Test 1.5: Test serialization to memory
        cmsUInt32Number memSize = 0;
        
        // First call to get required size
        cmsBool result1 = cmsSaveProfileToMem(hProfile, NULL, &memSize);
        
        if (result1 && memSize > 0 && memSize < 0x1000000) { // Reasonable size limit
            void* memBuffer = malloc(memSize);
            if (memBuffer) {
                // Second call to actually serialize
                cmsBool result2 = cmsSaveProfileToMem(hProfile, memBuffer, &memSize);
                
                if (result2) {
                    // Test parsing the serialized profile
                    cmsHPROFILE hParsed = cmsOpenProfileFromMem(memBuffer, memSize);
                    if (hParsed) {
                        // Verify the round-trip serialization
                        cmsColorSpaceSignature cs = cmsGetColorSpace(hParsed);
                        cmsInt32Number tagCount = cmsGetTagCount(hParsed);
                        
                        // Read back the tags we wrote
                        void* wtpt = cmsReadTag(hParsed, cmsSigWhitePointTag);
                        void* desc = cmsReadTag(hParsed, cmsSigProfileDescriptionTag);
                        void* cprt = cmsReadTag(hParsed, cmsSigCopyrightTag);
                        
                        cmsCloseProfile(hParsed);
                    }
                }
                
                free(memBuffer);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Stress test serialization with extreme tag counts
    if (size >= 256) {
        cmsHPROFILE hStress = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hStress) {
            // Write many tags with various data
            const cmsTagSignature tags[] = {
                cmsSigWhitePointTag, cmsSigRedColorantTag, cmsSigGreenColorantTag,
                cmsSigBlueColorantTag, cmsSigProfileDescriptionTag, cmsSigCopyrightTag,
                cmsSigDeviceMfgDescTag, cmsSigDeviceModelDescTag, cmsSigViewingCondDescTag,
                cmsSigTechnologyTag, cmsSigMediaWhitePointTag, cmsSigMediaBlackPointTag,
                cmsSigRedTRCTag, cmsSigGreenTRCTag, cmsSigBlueTRCTag
            };
            
            size_t numTags = sizeof(tags) / sizeof(tags[0]);
            
            for (size_t i = 0; i < numTags && i * 16 < size; i++) {
                size_t offset = i * 16;
                
                switch (i % 4) {
                    case 0: // XYZ data
                        if (offset + 12 <= size) {
                            cmsCIEXYZ xyz;
                            memcpy(&xyz, data + offset, sizeof(xyz));
                            // Clamp values
                            xyz.X = (xyz.X < 0) ? 0.1 : (xyz.X > 5.0 ? 1.0 : xyz.X);
                            xyz.Y = (xyz.Y < 0) ? 0.1 : (xyz.Y > 5.0 ? 1.0 : xyz.Y);
                            xyz.Z = (xyz.Z < 0) ? 0.1 : (xyz.Z > 5.0 ? 1.0 : xyz.Z);
                            cmsWriteTag(hStress, tags[i], &xyz);
                        }
                        break;
                        
                    case 1: // Text data
                        {
                            char text[64];
                            size_t text_size = (offset + 32 <= size) ? 32 : size - offset;
                            if (text_size > 0) {
                                memcpy(text, data + offset, text_size);
                                text[text_size - 1] = '\0'; // Ensure termination
                                cmsWriteTag(hStress, tags[i], text);
                            }
                        }
                        break;
                        
                    case 2: // Curve data
                        {
                            double gamma = 1.0 + ((data[offset] / 255.0) * 3.0); // 1.0 to 4.0
                            cmsToneCurve* curve = cmsBuildGamma(NULL, gamma);
                            if (curve) {
                                cmsWriteTag(hStress, tags[i], curve);
                                cmsFreeToneCurve(curve);
                            }
                        }
                        break;
                        
                    case 3: // Technology signature
                        {
                            cmsUInt32Number tech;
                            if (offset + 4 <= size) {
                                memcpy(&tech, data + offset, 4);
                                cmsWriteTag(hStress, tags[i], &tech);
                            }
                        }
                        break;
                }
            }
            
            // Try to serialize this complex profile
            cmsUInt32Number stressSize = 0;
            if (cmsSaveProfileToMem(hStress, NULL, &stressSize)) {
                if (stressSize > 0 && stressSize < 0x10000000) {
                    void* stressBuffer = malloc(stressSize);
                    if (stressBuffer) {
                        if (cmsSaveProfileToMem(hStress, stressBuffer, &stressSize)) {
                            // Test parsing the complex serialized profile
                            cmsHPROFILE hStressParsed = cmsOpenProfileFromMem(stressBuffer, stressSize);
                            if (hStressParsed) {
                                // Test reading back all the tags
                                for (size_t i = 0; i < numTags; i++) {
                                    void* tagData = cmsReadTag(hStressParsed, tags[i]);
                                }
                                cmsCloseProfile(hStressParsed);
                            }
                        }
                        free(stressBuffer);
                    }
                }
            }
            
            cmsCloseProfile(hStress);
        }
    }

    // Test 3: Test serialization with corrupted/invalid data
    if (size >= 128) {
        cmsHPROFILE hCorrupt = cmsCreateLab4Profile(NULL);
        if (hCorrupt) {
            // Test writing invalid XYZ values
            cmsCIEXYZ badXYZ;
            memcpy(&badXYZ, data, sizeof(badXYZ));
            
            // Include extreme values that might cause serialization issues
            if (data[0] & 1) badXYZ.X = HUGE_VAL;
            if (data[1] & 1) badXYZ.Y = -HUGE_VAL;
            if (data[2] & 1) badXYZ.Z = 0.0/0.0; // NaN
            
            cmsWriteTag(hCorrupt, cmsSigWhitePointTag, &badXYZ);
            
            // Test writing very long text
            char* longText = malloc(10000);
            if (longText) {
                for (int i = 0; i < 9999; i++) {
                    longText[i] = 'A' + (data[i % size] % 26);
                }
                longText[9999] = '\0';
                
                cmsWriteTag(hCorrupt, cmsSigProfileDescriptionTag, longText);
                free(longText);
            }
            
            // Test writing malformed MLU
            cmsMLU* badMLU = cmsMLUalloc(NULL, 100); // Large count
            if (badMLU) {
                // Add many entries with fuzzed language/country codes
                for (int i = 0; i < 50 && i * 8 < size; i++) {
                    char lang[3] = {data[i * 8], data[i * 8 + 1], 0};
                    char country[3] = {data[i * 8 + 2], data[i * 8 + 3], 0};
                    
                    wchar_t wide_text[100];
                    for (int j = 0; j < 99 && i * 8 + j + 4 < size; j++) {
                        wide_text[j] = (wchar_t)data[i * 8 + j + 4];
                    }
                    wide_text[99] = L'\0';
                    
                    cmsMLUsetWide(badMLU, lang, country, wide_text);
                }
                
                cmsWriteTag(hCorrupt, cmsSigDeviceMfgDescTag, badMLU);
                cmsMLUfree(badMLU);
            }
            
            // Attempt serialization of corrupted profile
            cmsUInt32Number corruptSize = 0;
            if (cmsSaveProfileToMem(hCorrupt, NULL, &corruptSize)) {
                if (corruptSize > 0 && corruptSize < 0x20000000) {
                    void* corruptBuffer = malloc(corruptSize);
                    if (corruptBuffer) {
                        cmsSaveProfileToMem(hCorrupt, corruptBuffer, &corruptSize);
                        
                        // Test parsing the corrupted serialized data
                        cmsHPROFILE hCorruptParsed = cmsOpenProfileFromMem(corruptBuffer, corruptSize);
                        if (hCorruptParsed) {
                            cmsCloseProfile(hCorruptParsed);
                        }
                        
                        free(corruptBuffer);
                    }
                }
            }
            
            cmsCloseProfile(hCorrupt);
        }
    }

    // Test 4: Test file-based serialization
    if (size >= 64) {
        cmsHPROFILE hFile = cmsCreateGrayProfile(NULL, NULL);
        if (hFile) {
            // Add some fuzzed content
            if (size >= 32) {
                char desc[128];
                size_t desc_len = (size > 100) ? 100 : size;
                memcpy(desc, data, desc_len);
                desc[desc_len] = '\0';
                cmsWriteTag(hFile, cmsSigProfileDescriptionTag, desc);
            }
            
            // Save to temporary file
            char temp_filename[] = "/tmp/lcms_serial_XXXXXX";
            int fd = mkstemp(temp_filename);
            if (fd != -1) {
                close(fd);
                
                // Test file serialization
                cmsBool saved = cmsSaveProfileToFile(hFile, temp_filename);
                if (saved) {
                    // Test loading back
                    cmsHPROFILE hLoaded = cmsOpenProfileFromFile(temp_filename, "r");
                    if (hLoaded) {
                        // Compare content
                        cmsColorSpaceSignature cs1 = cmsGetColorSpace(hFile);
                        cmsColorSpaceSignature cs2 = cmsGetColorSpace(hLoaded);
                        
                        void* desc1 = cmsReadTag(hFile, cmsSigProfileDescriptionTag);
                        void* desc2 = cmsReadTag(hLoaded, cmsSigProfileDescriptionTag);
                        
                        cmsCloseProfile(hLoaded);
                    }
                }
                
                unlink(temp_filename);
            }
            
            cmsCloseProfile(hFile);
        }
    }

    // Test 5: Test serialization with buffer size manipulation
    if (size >= 64) {
        cmsHPROFILE hBuffer = cmsCreate_sRGBProfile();
        if (hBuffer) {
            // Get the real size needed
            cmsUInt32Number realSize = 0;
            cmsSaveProfileToMem(hBuffer, NULL, &realSize);
            
            if (realSize > 0 && realSize < 0x1000000) {
                // Test with various buffer sizes
                cmsUInt32Number testSizes[] = {
                    1,              // Too small
                    realSize / 2,   // Half size
                    realSize - 1,   // Just under
                    realSize,       // Exact
                    realSize + 100, // Oversized
                    0xFFFFFFFF     // Maximum
                };
                
                for (int i = 0; i < 6; i++) {
                    cmsUInt32Number testSize = testSizes[i];
                    
                    // Skip unreasonable allocations
                    if (testSize > 0x10000000) continue;
                    
                    void* testBuffer = malloc(testSize > realSize ? realSize : testSize);
                    if (testBuffer) {
                        cmsUInt32Number actualSize = testSize;
                        cmsBool result = cmsSaveProfileToMem(hBuffer, testBuffer, &actualSize);
                        
                        // If successful and we have enough data, try parsing
                        if (result && actualSize >= 128) {
                            cmsHPROFILE hTest = cmsOpenProfileFromMem(testBuffer, actualSize);
                            if (hTest) {
                                cmsCloseProfile(hTest);
                            }
                        }
                        
                        free(testBuffer);
                    }
                }
            }
            
            cmsCloseProfile(hBuffer);
        }
    }

    return 0;
}