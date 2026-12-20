#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test _cmsNewTag, _cmsSearchTag and metadata management for validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile operations that exercise tag management internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading and searching for tags exercises _cmsSearchTag
        
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 30; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // This exercises tag search and retrieval
                void* tagData = cmsReadTag(hProfile, sig);
                
                // Check if tag exists (exercises search functionality)
                cmsBool exists = cmsIsTag(hProfile, sig);
            }
        }
        
        // Test searching for common tags
        const cmsTagSignature commonTags[] = {
            cmsSigWhitePointTag, cmsSigRedColorantTag, cmsSigGreenColorantTag,
            cmsSigBlueColorantTag, cmsSigProfileDescriptionTag, cmsSigCopyrightTag,
            cmsSigRedTRCTag, cmsSigGreenTRCTag, cmsSigBlueTRCTag, cmsSigAToB0Tag,
            cmsSigBToA0Tag, cmsSigDeviceMfgDescTag, cmsSigDeviceModelDescTag,
            cmsSigTechnologyTag, cmsSigMediaWhitePointTag, cmsSigMediaBlackPointTag
        };
        
        for (size_t i = 0; i < sizeof(commonTags) / sizeof(commonTags[0]); i++) {
            cmsBool exists = cmsIsTag(hProfile, commonTags[i]);
            if (exists) {
                void* tagData = cmsReadTag(hProfile, commonTags[i]);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profile and write many tags (exercises _cmsNewTag)
    if (size >= 256) {
        cmsHPROFILE hTestProfile = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hTestProfile) {
            // Write various types of tags to exercise tag creation
            
            // Test writing XYZ tags
            if (size >= 12) {
                cmsCIEXYZ xyz;
                memcpy(&xyz, data, sizeof(xyz));
                // Normalize to reasonable values
                xyz.X = (xyz.X < 0) ? 0.1 : (xyz.X > 2.0 ? 1.0 : xyz.X);
                xyz.Y = (xyz.Y < 0) ? 0.1 : (xyz.Y > 2.0 ? 1.0 : xyz.Y);
                xyz.Z = (xyz.Z < 0) ? 0.1 : (xyz.Z > 2.0 ? 1.0 : xyz.Z);
                
                cmsWriteTag(hTestProfile, cmsSigWhitePointTag, &xyz);
                cmsWriteTag(hTestProfile, cmsSigRedColorantTag, &xyz);
                cmsWriteTag(hTestProfile, cmsSigGreenColorantTag, &xyz);
                cmsWriteTag(hTestProfile, cmsSigBlueColorantTag, &xyz);
            }
            
            // Test writing text tags with various lengths
            for (int i = 0; i < 10 && i * 20 + 32 <= size; i++) {
                char text[64];
                size_t textLen = (i * 2 + 5) % 50; // Variable lengths
                if (textLen > 0 && i * 20 + 32 + textLen <= size) {
                    memcpy(text, data + i * 20 + 32, textLen);
                    text[textLen] = '\0';
                    
                    // Write to different text tags
                    switch (i % 5) {
                        case 0:
                            cmsWriteTag(hTestProfile, cmsSigProfileDescriptionTag, text);
                            break;
                        case 1:
                            cmsWriteTag(hTestProfile, cmsSigCopyrightTag, text);
                            break;
                        case 2:
                            cmsWriteTag(hTestProfile, cmsSigDeviceMfgDescTag, text);
                            break;
                        case 3:
                            cmsWriteTag(hTestProfile, cmsSigDeviceModelDescTag, text);
                            break;
                        case 4:
                            cmsWriteTag(hTestProfile, cmsSigViewingCondDescTag, text);
                            break;
                    }
                }
            }
            
            // Test writing signature tags
            for (int i = 0; i < 5 && i * 4 + 4 <= size; i++) {
                cmsUInt32Number sig;
                memcpy(&sig, data + i * 4, 4);
                
                switch (i) {
                    case 0:
                        cmsWriteTag(hTestProfile, cmsSigTechnologyTag, &sig);
                        break;
                    case 1:
                        cmsWriteTag(hTestProfile, cmsSigColorimetricIntentImageStateTag, &sig);
                        break;
                    case 2:
                        cmsWriteTag(hTestProfile, cmsSigPerceptualRenderingIntentGamutTag, &sig);
                        break;
                    case 3:
                        cmsWriteTag(hTestProfile, cmsSigSaturationRenderingIntentGamutTag, &sig);
                        break;
                }
            }
            
            // Now test searching for all the tags we just created
            const cmsTagSignature testTags[] = {
                cmsSigWhitePointTag, cmsSigRedColorantTag, cmsSigGreenColorantTag,
                cmsSigBlueColorantTag, cmsSigProfileDescriptionTag, cmsSigCopyrightTag,
                cmsSigDeviceMfgDescTag, cmsSigDeviceModelDescTag, cmsSigViewingCondDescTag,
                cmsSigTechnologyTag, cmsSigColorimetricIntentImageStateTag,
                cmsSigPerceptualRenderingIntentGamutTag, cmsSigSaturationRenderingIntentGamutTag
            };
            
            for (size_t i = 0; i < sizeof(testTags) / sizeof(testTags[0]); i++) {
                cmsBool exists = cmsIsTag(hTestProfile, testTags[i]);
                if (exists) {
                    void* tagData = cmsReadTag(hTestProfile, testTags[i]);
                    
                    // Try to read the tag signature to test indexing
                    cmsInt32Number tagCount = cmsGetTagCount(hTestProfile);
                    for (cmsInt32Number j = 0; j < tagCount; j++) {
                        cmsTagSignature foundSig = cmsGetTagSignature(hTestProfile, j);
                        if (foundSig == testTags[i]) {
                            break; // Found the tag at index j
                        }
                    }
                }
            }
            
            cmsCloseProfile(hTestProfile);
        }
    }

    // Test 3: Test tag operations with extreme tag signatures
    if (size >= 128) {
        cmsHPROFILE hExtremeProfile = cmsCreateGrayProfile(NULL, NULL);
        if (hExtremeProfile) {
            // Test with extreme signature values that might cause indexing issues
            
            const cmsUInt32Number extremeSigs[] = {
                0x00000000, // Null signature
                0xFFFFFFFF, // Max signature
                0x80000000, // Sign bit set
                0x7FFFFFFF, // Max positive
                0x12345678, // Regular value
                (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3], // Fuzz data
                (data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7],
                (data[8] << 24) | (data[9] << 16) | (data[10] << 8) | data[11]
            };
            
            // Try to search for extreme signatures (should not crash)
            for (size_t i = 0; i < sizeof(extremeSigs) / sizeof(extremeSigs[0]); i++) {
                cmsTagSignature sig = (cmsTagSignature)extremeSigs[i];
                
                // Test searching for non-existent extreme signatures
                cmsBool exists = cmsIsTag(hExtremeProfile, sig);
                void* tagData = cmsReadTag(hExtremeProfile, sig);
            }
            
            // Write some data and then try extreme searches again
            char testText[] = "Test extreme signatures";
            cmsWriteTag(hExtremeProfile, cmsSigProfileDescriptionTag, testText);
            
            cmsUInt32Number testSig = 0x74657374; // 'test'
            cmsWriteTag(hExtremeProfile, cmsSigTechnologyTag, &testSig);
            
            // Search again with extreme values
            for (size_t i = 0; i < sizeof(extremeSigs) / sizeof(extremeSigs[0]); i++) {
                cmsTagSignature sig = (cmsTagSignature)extremeSigs[i];
                cmsBool exists = cmsIsTag(hExtremeProfile, sig);
                void* tagData = cmsReadTag(hExtremeProfile, sig);
            }
            
            cmsCloseProfile(hExtremeProfile);
        }
    }

    // Test 4: Test tag indexing with various access patterns
    if (size >= 64) {
        cmsHPROFILE hIndexProfile = cmsCreate_sRGBProfile();
        if (hIndexProfile) {
            // Get the tag count
            cmsInt32Number totalTags = cmsGetTagCount(hIndexProfile);
            
            // Test various indexing patterns that might expose issues
            
            // Test 1: Sequential access
            for (cmsInt32Number i = 0; i < totalTags && i < 50; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hIndexProfile, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hIndexProfile, sig);
                }
            }
            
            // Test 2: Reverse access
            for (cmsInt32Number i = totalTags - 1; i >= 0 && i < 50; i--) {
                cmsTagSignature sig = cmsGetTagSignature(hIndexProfile, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hIndexProfile, sig);
                }
            }
            
            // Test 3: Random access with fuzz indices
            for (int i = 0; i < 20 && i < size; i++) {
                cmsInt32Number index = (cmsInt32Number)((data[i] % (totalTags + 10)) - 5);
                cmsTagSignature sig = cmsGetTagSignature(hIndexProfile, index);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hIndexProfile, sig);
                }
            }
            
            // Test 4: Extreme indices
            const cmsInt32Number extremeIndices[] = {
                -1, -10, -100, -1000, -0x7FFFFFFF,
                totalTags, totalTags + 1, totalTags + 100, 
                0x7FFFFFFF, 0x80000000
            };
            
            for (size_t i = 0; i < sizeof(extremeIndices) / sizeof(extremeIndices[0]); i++) {
                cmsTagSignature sig = cmsGetTagSignature(hIndexProfile, extremeIndices[i]);
            }
            
            cmsCloseProfile(hIndexProfile);
        }
    }

    // Test 5: Test writing and immediately searching for tags
    if (size >= 100) {
        cmsHPROFILE hRapidProfile = cmsCreateLab4Profile(NULL);
        if (hRapidProfile) {
            // Rapid write and search operations
            
            for (int i = 0; i < 20 && i * 4 + 20 <= size; i++) {
                // Create variable tag signatures from fuzz data
                cmsUInt32Number sigData;
                memcpy(&sigData, data + i * 4, 4);
                
                // Make sure it's a somewhat valid signature (printable chars)
                cmsUInt32Number validSig = 0x74657374 + i; // 'test' + i
                
                char tagText[32];
                snprintf(tagText, sizeof(tagText), "Tag_%d", i);
                
                // Map to known tag types
                cmsTagSignature knownSigs[] = {
                    cmsSigProfileDescriptionTag, cmsSigCopyrightTag, cmsSigDeviceMfgDescTag,
                    cmsSigDeviceModelDescTag, cmsSigViewingCondDescTag, cmsSigTechnologyTag,
                    cmsSigColorimetricIntentImageStateTag, cmsSigPerceptualRenderingIntentGamutTag
                };
                
                cmsTagSignature targetSig = knownSigs[i % (sizeof(knownSigs) / sizeof(knownSigs[0]))];
                
                if (i % 2 == 0) {
                    // Write text tag
                    cmsWriteTag(hRapidProfile, targetSig, tagText);
                } else {
                    // Write signature tag
                    cmsWriteTag(hRapidProfile, targetSig, &validSig);
                }
                
                // Immediately search for the tag we just wrote
                cmsBool exists = cmsIsTag(hRapidProfile, targetSig);
                if (exists) {
                    void* tagData = cmsReadTag(hRapidProfile, targetSig);
                }
                
                // Search for a non-existent tag with fuzz signature
                cmsTagSignature fuzzSig = (cmsTagSignature)sigData;
                cmsBool fuzzExists = cmsIsTag(hRapidProfile, fuzzSig);
                void* fuzzData = cmsReadTag(hRapidProfile, fuzzSig);
            }
            
            cmsCloseProfile(hRapidProfile);
        }
    }

    // Test 6: Test tag operations on profile with many tags
    if (size >= 200) {
        cmsHPROFILE hManyTagsProfile = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hManyTagsProfile) {
            // Create profile with maximum number of reasonable tags
            
            // Add many different types of tags
            const struct {
                cmsTagSignature sig;
                int dataType; // 0=XYZ, 1=text, 2=signature, 3=curve
            } manyTags[] = {
                {cmsSigWhitePointTag, 0}, {cmsSigRedColorantTag, 0}, {cmsSigGreenColorantTag, 0},
                {cmsSigBlueColorantTag, 0}, {cmsSigProfileDescriptionTag, 1}, {cmsSigCopyrightTag, 1},
                {cmsSigDeviceMfgDescTag, 1}, {cmsSigDeviceModelDescTag, 1}, {cmsSigViewingCondDescTag, 1},
                {cmsSigTechnologyTag, 2}, {cmsSigColorimetricIntentImageStateTag, 2}, 
                {cmsSigPerceptualRenderingIntentGamutTag, 2}, {cmsSigSaturationRenderingIntentGamutTag, 2},
                {cmsSigRedTRCTag, 3}, {cmsSigGreenTRCTag, 3}, {cmsSigBlueTRCTag, 3},
                {cmsSigMediaWhitePointTag, 0}, {cmsSigMediaBlackPointTag, 0}
            };
            
            for (size_t i = 0; i < sizeof(manyTags) / sizeof(manyTags[0]); i++) {
                switch (manyTags[i].dataType) {
                    case 0: // XYZ
                        {
                            cmsCIEXYZ xyz = {0.95047, 1.0, 1.08883};
                            if (i * 12 + 12 <= size) {
                                memcpy(&xyz, data + i * 12, sizeof(xyz));
                                xyz.X = (xyz.X < 0) ? 0.1 : (xyz.X > 2.0 ? 1.0 : xyz.X);
                                xyz.Y = (xyz.Y < 0) ? 0.1 : (xyz.Y > 2.0 ? 1.0 : xyz.Y);
                                xyz.Z = (xyz.Z < 0) ? 0.1 : (xyz.Z > 2.0 ? 1.0 : xyz.Z);
                            }
                            cmsWriteTag(hManyTagsProfile, manyTags[i].sig, &xyz);
                        }
                        break;
                    case 1: // Text
                        {
                            char text[64];
                            snprintf(text, sizeof(text), "Tag_%zu", i);
                            if (i * 8 + 32 < size) {
                                size_t textLen = data[i * 8] % 30;
                                if (textLen > 0 && i * 8 + textLen < size) {
                                    memcpy(text, data + i * 8 + 1, textLen);
                                    text[textLen] = '\0';
                                }
                            }
                            cmsWriteTag(hManyTagsProfile, manyTags[i].sig, text);
                        }
                        break;
                    case 2: // Signature
                        {
                            cmsUInt32Number sig = 0x74657374; // 'test'
                            if (i * 4 + 4 <= size) {
                                memcpy(&sig, data + i * 4, 4);
                            }
                            cmsWriteTag(hManyTagsProfile, manyTags[i].sig, &sig);
                        }
                        break;
                    case 3: // Curve
                        {
                            double gamma = 2.2;
                            if (i + 1 < size) {
                                gamma = 1.0 + (data[i] / 255.0) * 3.0; // 1.0 to 4.0
                            }
                            cmsToneCurve* curve = cmsBuildGamma(NULL, gamma);
                            if (curve) {
                                cmsWriteTag(hManyTagsProfile, manyTags[i].sig, curve);
                                cmsFreeToneCurve(curve);
                            }
                        }
                        break;
                }
            }
            
            // Now perform intensive search operations on the many-tag profile
            cmsInt32Number finalTagCount = cmsGetTagCount(hManyTagsProfile);
            
            // Search for every tag multiple times
            for (int iteration = 0; iteration < 5; iteration++) {
                for (size_t i = 0; i < sizeof(manyTags) / sizeof(manyTags[0]); i++) {
                    cmsBool exists = cmsIsTag(hManyTagsProfile, manyTags[i].sig);
                    if (exists) {
                        void* tagData = cmsReadTag(hManyTagsProfile, manyTags[i].sig);
                    }
                }
                
                // Also search by index
                for (cmsInt32Number i = 0; i < finalTagCount; i++) {
                    cmsTagSignature sig = cmsGetTagSignature(hManyTagsProfile, i);
                    if (sig != 0) {
                        void* tagData = cmsReadTag(hManyTagsProfile, sig);
                    }
                }
            }
            
            cmsCloseProfile(hManyTagsProfile);
        }
    }

    return 0;
}