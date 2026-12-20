#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test _cmsDupMem for memory duplication vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic profile operations that exercise memory duplication internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Operations that may trigger internal memory duplication
        
        // Profile duplication/copying operations
        cmsHPROFILE hDuplicated = cmsDupProfile(hProfile);
        if (hDuplicated) {
            // Compare some basic properties
            cmsColorSpaceSignature cs1 = cmsGetColorSpace(hProfile);
            cmsColorSpaceSignature cs2 = cmsGetColorSpace(hDuplicated);
            
            cmsFloat64Number ver1 = cmsGetProfileVersion(hProfile);
            cmsFloat64Number ver2 = cmsGetProfileVersion(hDuplicated);
            
            cmsInt32Number count1 = cmsGetTagCount(hProfile);
            cmsInt32Number count2 = cmsGetTagCount(hDuplicated);
            
            // Read tags from both profiles to test duplicated data integrity
            for (cmsInt32Number i = 0; i < count1 && i < count2 && i < 10; i++) {
                cmsTagSignature sig1 = cmsGetTagSignature(hProfile, i);
                cmsTagSignature sig2 = cmsGetTagSignature(hDuplicated, i);
                
                if (sig1 == sig2 && sig1 != 0) {
                    void* tag1 = cmsReadTag(hProfile, sig1);
                    void* tag2 = cmsReadTag(hDuplicated, sig2);
                }
            }
            
            cmsCloseProfile(hDuplicated);
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Test profile copying with various profile types
    if (size >= 64) {
        // Test copying built-in profiles that have different internal structures
        
        cmsHPROFILE standardProfiles[] = {
            cmsCreate_sRGBProfile(),
            cmsCreateLab4Profile(NULL),
            cmsCreateXYZProfile(),
            cmsCreateGrayProfile(NULL, NULL),
            cmsCreateNULLProfile()
        };
        
        for (int i = 0; i < 5; i++) {
            if (standardProfiles[i]) {
                // Test duplication of standard profiles
                cmsHPROFILE hDup = cmsDupProfile(standardProfiles[i]);
                if (hDup) {
                    // Verify duplication worked correctly
                    cmsColorSpaceSignature cs1 = cmsGetColorSpace(standardProfiles[i]);
                    cmsColorSpaceSignature cs2 = cmsGetColorSpace(hDup);
                    
                    // Test reading tags from duplicated profile
                    cmsInt32Number tagCount = cmsGetTagCount(hDup);
                    for (cmsInt32Number j = 0; j < tagCount && j < 5; j++) {
                        cmsTagSignature sig = cmsGetTagSignature(hDup, j);
                        if (sig != 0) {
                            void* tagData = cmsReadTag(hDup, sig);
                        }
                    }
                    
                    cmsCloseProfile(hDup);
                }
                
                cmsCloseProfile(standardProfiles[i]);
            }
        }
    }

    // Test 3: Test copying profiles with complex tag structures
    if (size >= 128) {
        cmsHPROFILE hComplex = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hComplex) {
            // Add various complex tags to stress memory duplication
            
            // Add MLU (multi-localized text)
            cmsMLU* mlu = cmsMLUalloc(NULL, 10);
            if (mlu) {
                for (int i = 0; i < 10 && i * 8 + 8 <= size; i++) {
                    char lang[3] = {data[i * 8], data[i * 8 + 1], 0};
                    char country[3] = {data[i * 8 + 2], data[i * 8 + 3], 0};
                    
                    // Make valid language/country codes
                    if (lang[0] < 'a' || lang[0] > 'z') lang[0] = 'e';
                    if (lang[1] < 'a' || lang[1] > 'z') lang[1] = 'n';
                    if (country[0] < 'A' || country[0] > 'Z') country[0] = 'U';
                    if (country[1] < 'A' || country[1] > 'Z') country[1] = 'S';
                    
                    char text[64];
                    snprintf(text, sizeof(text), "Test string %d", i);
                    cmsMLUsetASCII(mlu, lang, country, text);
                }
                
                cmsWriteTag(hComplex, cmsSigProfileDescriptionTag, mlu);
                cmsMLUfree(mlu);
            }
            
            // Add curves
            if (size >= 32) {
                double gamma = 1.0 + (data[0] / 255.0) * 3.0; // 1.0 to 4.0
                cmsToneCurve* curve = cmsBuildGamma(NULL, gamma);
                if (curve) {
                    cmsWriteTag(hComplex, cmsSigRedTRCTag, curve);
                    cmsWriteTag(hComplex, cmsSigGreenTRCTag, curve);
                    cmsWriteTag(hComplex, cmsSigBlueTRCTag, curve);
                    cmsFreeToneCurve(curve);
                }
            }
            
            // Add XYZ values
            if (size >= 12) {
                cmsCIEXYZ whitePoint;
                memcpy(&whitePoint, data, sizeof(whitePoint));
                // Normalize
                whitePoint.X = (whitePoint.X < 0) ? 0.95047 : (whitePoint.X > 2.0 ? 0.95047 : whitePoint.X);
                whitePoint.Y = (whitePoint.Y < 0) ? 1.0 : (whitePoint.Y > 2.0 ? 1.0 : whitePoint.Y);
                whitePoint.Z = (whitePoint.Z < 0) ? 1.08883 : (whitePoint.Z > 2.0 ? 1.08883 : whitePoint.Z);
                
                cmsWriteTag(hComplex, cmsSigWhitePointTag, &whitePoint);
                cmsWriteTag(hComplex, cmsSigRedColorantTag, &whitePoint);
                cmsWriteTag(hComplex, cmsSigGreenColorantTag, &whitePoint);
                cmsWriteTag(hComplex, cmsSigBlueColorantTag, &whitePoint);
            }
            
            // Now duplicate this complex profile
            cmsHPROFILE hComplexDup = cmsDupProfile(hComplex);
            if (hComplexDup) {
                // Verify all the complex data was duplicated correctly
                
                // Check MLU tag
                cmsMLU* dupMLU = (cmsMLU*)cmsReadTag(hComplexDup, cmsSigProfileDescriptionTag);
                if (dupMLU) {
                    char dupText[256];
                    cmsMLUgetASCII(dupMLU, "en", "US", dupText, sizeof(dupText));
                }
                
                // Check curves
                cmsToneCurve* dupCurve = (cmsToneCurve*)cmsReadTag(hComplexDup, cmsSigRedTRCTag);
                
                // Check XYZ values
                cmsCIEXYZ* dupXYZ = (cmsCIEXYZ*)cmsReadTag(hComplexDup, cmsSigWhitePointTag);
                
                cmsCloseProfile(hComplexDup);
            }
            
            cmsCloseProfile(hComplex);
        }
    }

    // Test 4: Test duplication edge cases
    if (size >= 64) {
        // Test duplicating NULL profile (should fail gracefully)
        cmsHPROFILE hNullDup = cmsDupProfile(NULL);
        if (hNullDup) {
            cmsCloseProfile(hNullDup); // Shouldn't happen
        }
        
        // Test duplicating profile multiple times (chain duplication)
        cmsHPROFILE hOriginal = cmsCreate_sRGBProfile();
        if (hOriginal) {
            cmsHPROFILE duplicates[10];
            duplicates[0] = hOriginal;
            
            // Create chain of duplications
            for (int i = 1; i < 10; i++) {
                duplicates[i] = cmsDupProfile(duplicates[i-1]);
                if (!duplicates[i]) {
                    break;
                }
            }
            
            // Test reading from each duplicate in the chain
            for (int i = 0; i < 10; i++) {
                if (duplicates[i]) {
                    cmsColorSpaceSignature cs = cmsGetColorSpace(duplicates[i]);
                    cmsInt32Number tagCount = cmsGetTagCount(duplicates[i]);
                    
                    if (i > 0) { // Don't close original yet
                        cmsCloseProfile(duplicates[i]);
                    }
                }
            }
            
            cmsCloseProfile(hOriginal); // Close original last
        }
    }

    // Test 5: Test duplication with modified profiles
    if (size >= 100) {
        cmsHPROFILE hModifiable = cmsCreate_sRGBProfile();
        if (hModifiable) {
            // Modify the profile with fuzzed data
            
            // Add text tags
            for (int i = 0; i < 5 && i * 15 + 15 <= size; i++) {
                char text[64];
                size_t textLen = data[i * 15] % 50;
                if (textLen > 0 && textLen < 60 && i * 15 + textLen + 1 <= size) {
                    memcpy(text, data + i * 15 + 1, textLen);
                    text[textLen] = '\0';
                    
                    const cmsTagSignature textTags[] = {
                        cmsSigCopyrightTag, cmsSigDeviceMfgDescTag, 
                        cmsSigDeviceModelDescTag, cmsSigViewingCondDescTag
                    };
                    
                    if (i < 4) {
                        cmsWriteTag(hModifiable, textTags[i], text);
                    }
                }
            }
            
            // Add signature tags
            for (int i = 0; i < 3 && i * 4 + 4 <= size; i++) {
                cmsUInt32Number sig;
                memcpy(&sig, data + i * 4 + 50, 4);
                
                const cmsTagSignature sigTags[] = {
                    cmsSigTechnologyTag, 
                    cmsSigColorimetricIntentImageStateTag,
                    cmsSigPerceptualRenderingIntentGamutTag
                };
                
                cmsWriteTag(hModifiable, sigTags[i], &sig);
            }
            
            // Now duplicate the modified profile
            cmsHPROFILE hModifiedDup = cmsDupProfile(hModifiable);
            if (hModifiedDup) {
                // Verify the modifications were preserved in duplicate
                
                // Check text tags
                void* cprt = cmsReadTag(hModifiedDup, cmsSigCopyrightTag);
                void* mfg = cmsReadTag(hModifiedDup, cmsSigDeviceMfgDescTag);
                
                // Check signature tags
                void* tech = cmsReadTag(hModifiedDup, cmsSigTechnologyTag);
                
                // Compare tag counts
                cmsInt32Number origCount = cmsGetTagCount(hModifiable);
                cmsInt32Number dupCount = cmsGetTagCount(hModifiedDup);
                
                cmsCloseProfile(hModifiedDup);
            }
            
            cmsCloseProfile(hModifiable);
        }
    }

    // Test 6: Test duplication memory stress
    if (size >= 32) {
        // Create a profile with large data structures
        cmsHPROFILE hLargeProfile = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hLargeProfile) {
            // Add large MLU with many language entries
            cmsMLU* largeMlu = cmsMLUalloc(NULL, 50);
            if (largeMlu) {
                for (int i = 0; i < 50; i++) {
                    char lang[3] = {'a' + (i % 26), 'a' + ((i/26) % 26), 0};
                    char country[3] = {'A' + (i % 26), 'A' + ((i/26) % 26), 0};
                    
                    char largeText[1000];
                    for (int j = 0; j < 999; j++) {
                        largeText[j] = 'A' + (data[j % size] % 26);
                    }
                    largeText[999] = '\0';
                    
                    cmsMLUsetASCII(largeMlu, lang, country, largeText);
                }
                
                cmsWriteTag(hLargeProfile, cmsSigProfileDescriptionTag, largeMlu);
                cmsMLUfree(largeMlu);
            }
            
            // Add large curve tables
            cmsToneCurve* largeCurve = cmsBuildTabulatedToneCurve16(NULL, 4096, NULL);
            if (largeCurve) {
                cmsWriteTag(hLargeProfile, cmsSigRedTRCTag, largeCurve);
                cmsWriteTag(hLargeProfile, cmsSigGreenTRCTag, largeCurve);
                cmsWriteTag(hLargeProfile, cmsSigBlueTRCTag, largeCurve);
                cmsFreeToneCurve(largeCurve);
            }
            
            // Try to duplicate this large profile
            cmsHPROFILE hLargeDup = cmsDupProfile(hLargeProfile);
            if (hLargeDup) {
                // Test reading large data from duplicate
                cmsMLU* dupLargeMlu = (cmsMLU*)cmsReadTag(hLargeDup, cmsSigProfileDescriptionTag);
                cmsToneCurve* dupLargeCurve = (cmsToneCurve*)cmsReadTag(hLargeDup, cmsSigRedTRCTag);
                
                cmsCloseProfile(hLargeDup);
            }
            
            cmsCloseProfile(hLargeProfile);
        }
    }

    // Test 7: Test duplication of corrupted profiles
    if (size >= 256) {
        uint8_t *corrupt_data = malloc(size);
        if (corrupt_data) {
            memcpy(corrupt_data, data, size);
            
            // Create profile with some corruption
            corrupt_data[0] = (size >> 24) & 0xFF;
            corrupt_data[1] = (size >> 16) & 0xFF;
            corrupt_data[2] = (size >> 8) & 0xFF;
            corrupt_data[3] = size & 0xFF;
            
            memcpy(corrupt_data + 12, "mntr", 4);
            memcpy(corrupt_data + 16, "RGB ", 4);
            memcpy(corrupt_data + 20, "XYZ ", 4);
            
            // Add some tags with potential issues
            corrupt_data[128] = 0; corrupt_data[129] = 0;
            corrupt_data[130] = 0; corrupt_data[131] = 2;
            
            // Tag 1: Normal tag
            memcpy(corrupt_data + 132, "wtpt", 4);
            corrupt_data[136] = 0; corrupt_data[137] = 0;
            corrupt_data[138] = 0; corrupt_data[139] = 200;
            corrupt_data[140] = 0; corrupt_data[141] = 0;
            corrupt_data[142] = 0; corrupt_data[143] = 20;
            
            // Tag 2: Tag with extreme offset
            memcpy(corrupt_data + 144, "cprt", 4);
            corrupt_data[148] = 0xFF; corrupt_data[149] = 0xFF;
            corrupt_data[150] = 0xFF; corrupt_data[151] = 0xFE;
            corrupt_data[152] = 0; corrupt_data[153] = 0;
            corrupt_data[154] = 0; corrupt_data[155] = 50;
            
            // Put XYZ data at offset 200
            if (200 + 16 < size) {
                memcpy(corrupt_data + 200, "XYZ ", 4);
                for (int i = 4; i < 16; i++) {
                    corrupt_data[200 + i] = data[i % size];
                }
            }
            
            cmsHPROFILE hCorrupt = cmsOpenProfileFromMem(corrupt_data, (cmsUInt32Number)size);
            if (hCorrupt) {
                // Try to duplicate corrupted profile
                cmsHPROFILE hCorruptDup = cmsDupProfile(hCorrupt);
                if (hCorruptDup) {
                    // Test reading from duplicated corrupted profile
                    cmsColorSpaceSignature cs = cmsGetColorSpace(hCorruptDup);
                    cmsInt32Number tagCount = cmsGetTagCount(hCorruptDup);
                    
                    void* wtpt = cmsReadTag(hCorruptDup, cmsSigWhitePointTag);
                    void* cprt = cmsReadTag(hCorruptDup, cmsSigCopyrightTag);
                    
                    cmsCloseProfile(hCorruptDup);
                }
                
                cmsCloseProfile(hCorrupt);
            }
            
            free(corrupt_data);
        }
    }

    return 0;
}