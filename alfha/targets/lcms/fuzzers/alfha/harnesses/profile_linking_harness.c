#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test _cmsLinkProfiles for profile chain validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile linking through transform creation
    cmsHPROFILE hProfile1 = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile1) {
        // Create standard profiles for linking tests
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        cmsHPROFILE hXYZ = cmsCreateXYZProfile();
        
        if (hsRGB && hLab && hXYZ) {
            // Test linking through multiprofile transform creation (triggers _cmsLinkProfiles)
            cmsColorSpaceSignature cs1 = cmsGetColorSpace(hProfile1);
            cmsUInt32Number inputFormat = TYPE_RGB_8;
            
            // Determine appropriate format based on colorspace
            switch (cs1) {
                case cmsSigRgbData: inputFormat = TYPE_RGB_8; break;
                case cmsSigCmykData: inputFormat = TYPE_CMYK_8; break;
                case cmsSigLabData: inputFormat = TYPE_Lab_8; break;
                case cmsSigXYZData: inputFormat = TYPE_XYZ_16; break;
                case cmsSigGrayData: inputFormat = TYPE_GRAY_8; break;
                default: inputFormat = TYPE_RGB_8; break;
            }
            
            // Test 1: Two-profile chain
            cmsHPROFILE chain2[2] = {hProfile1, hsRGB};
            cmsHTRANSFORM hTrans1 = cmsCreateMultiprofileTransform(
                chain2, 2, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            
            if (hTrans1) {
                // Test the linked transform
                uint8_t input[16] = {0};
                uint8_t output[16] = {0};
                
                size_t channels = T_CHANNELS(inputFormat);
                for (size_t i = 0; i < channels && i < 16 && i < size; i++) {
                    input[i] = data[i];
                }
                
                cmsDoTransform(hTrans1, input, output, 1);
                cmsDeleteTransform(hTrans1);
            }
            
            // Test 2: Three-profile chain 
            cmsHPROFILE chain3[3] = {hProfile1, hLab, hsRGB};
            cmsHTRANSFORM hTrans2 = cmsCreateMultiprofileTransform(
                chain3, 3, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            
            if (hTrans2) {
                uint8_t input[16] = {0};
                uint8_t output[16] = {0};
                
                size_t channels = T_CHANNELS(inputFormat);
                for (size_t i = 0; i < channels && i < 16 && i + 16 < size; i++) {
                    input[i] = data[i + 16];
                }
                
                cmsDoTransform(hTrans2, input, output, 1);
                cmsDeleteTransform(hTrans2);
            }
            
            // Test 3: Four-profile chain
            cmsHPROFILE chain4[4] = {hProfile1, hXYZ, hLab, hsRGB};
            cmsHTRANSFORM hTrans3 = cmsCreateMultiprofileTransform(
                chain4, 4, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            
            if (hTrans3) {
                uint8_t input[16] = {0};
                uint8_t output[16] = {0};
                
                size_t channels = T_CHANNELS(inputFormat);
                for (size_t i = 0; i < channels && i < 16 && i + 32 < size; i++) {
                    input[i] = data[i + 32];
                }
                
                cmsDoTransform(hTrans3, input, output, 1);
                cmsDeleteTransform(hTrans3);
            }
            
            // Test 4: Circular profile chain (should be handled gracefully)
            cmsHPROFILE chainCircular[3] = {hsRGB, hLab, hsRGB};
            cmsHTRANSFORM hTransCircular = cmsCreateMultiprofileTransform(
                chainCircular, 3, TYPE_RGB_8, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            
            if (hTransCircular) {
                uint8_t input[3] = {128, 128, 128};
                uint8_t output[3];
                cmsDoTransform(hTransCircular, input, output, 1);
                cmsDeleteTransform(hTransCircular);
            }
            
            // Test 5: Different intents in chain
            const cmsUInt32Number intents[] = {
                INTENT_PERCEPTUAL,
                INTENT_RELATIVE_COLORIMETRIC, 
                INTENT_SATURATION,
                INTENT_ABSOLUTE_COLORIMETRIC
            };
            
            for (int i = 0; i < 4; i++) {
                cmsHPROFILE chainIntent[2] = {hProfile1, hsRGB};
                cmsHTRANSFORM hTransIntent = cmsCreateMultiprofileTransform(
                    chainIntent, 2, inputFormat, TYPE_RGB_8, intents[i], 0);
                
                if (hTransIntent) {
                    cmsDeleteTransform(hTransIntent);
                }
            }
            
            // Test 6: Different flags that affect linking
            const cmsUInt32Number flags[] = {
                0,
                cmsFLAGS_NOCACHE,
                cmsFLAGS_NOOPTIMIZE,
                cmsFLAGS_BLACKPOINTCOMPENSATION,
                cmsFLAGS_GAMUTCHECK,
                cmsFLAGS_HIGHRESPRECALC,
                cmsFLAGS_LOWRESPRECALC
            };
            
            for (int i = 0; i < 7; i++) {
                cmsHPROFILE chainFlag[2] = {hProfile1, hsRGB};
                cmsHTRANSFORM hTransFlag = cmsCreateMultiprofileTransform(
                    chainFlag, 2, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, flags[i]);
                
                if (hTransFlag) {
                    cmsDeleteTransform(hTransFlag);
                }
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
        if (hXYZ) cmsCloseProfile(hXYZ);
        cmsCloseProfile(hProfile1);
    }

    // Test 7: Create multiple fuzzed profiles and link them
    if (size >= 256) {
        cmsHPROFILE fuzzedProfiles[4] = {NULL};
        int numProfiles = 0;
        
        // Try to create multiple profiles from different parts of fuzz data
        for (int i = 0; i < 4 && i * 64 + 128 <= size; i++) {
            size_t offset = i * 64;
            size_t profileSize = 128 + (size - offset - 128) / (4 - i);
            
            if (profileSize >= 128 && offset + profileSize <= size) {
                fuzzedProfiles[i] = cmsOpenProfileFromMem(
                    data + offset, (cmsUInt32Number)profileSize);
                if (fuzzedProfiles[i]) {
                    numProfiles++;
                }
            }
        }
        
        // Test linking multiple fuzzed profiles
        if (numProfiles >= 2) {
            // Test all valid profile pairs
            for (int i = 0; i < numProfiles - 1; i++) {
                for (int j = i + 1; j < numProfiles; j++) {
                    if (fuzzedProfiles[i] && fuzzedProfiles[j]) {
                        cmsHPROFILE pair[2] = {fuzzedProfiles[i], fuzzedProfiles[j]};
                        
                        cmsColorSpaceSignature cs1 = cmsGetColorSpace(fuzzedProfiles[i]);
                        cmsColorSpaceSignature cs2 = cmsGetColorSpace(fuzzedProfiles[j]);
                        
                        cmsUInt32Number fmt1 = TYPE_RGB_8;
                        cmsUInt32Number fmt2 = TYPE_RGB_8;
                        
                        // Determine formats
                        switch (cs1) {
                            case cmsSigRgbData: fmt1 = TYPE_RGB_8; break;
                            case cmsSigCmykData: fmt1 = TYPE_CMYK_8; break;
                            case cmsSigLabData: fmt1 = TYPE_Lab_8; break;
                            case cmsSigGrayData: fmt1 = TYPE_GRAY_8; break;
                            default: fmt1 = TYPE_RGB_8; break;
                        }
                        
                        switch (cs2) {
                            case cmsSigRgbData: fmt2 = TYPE_RGB_8; break;
                            case cmsSigCmykData: fmt2 = TYPE_CMYK_8; break;
                            case cmsSigLabData: fmt2 = TYPE_Lab_8; break;
                            case cmsSigGrayData: fmt2 = TYPE_GRAY_8; break;
                            default: fmt2 = TYPE_RGB_8; break;
                        }
                        
                        cmsHTRANSFORM hFuzzTrans = cmsCreateMultiprofileTransform(
                            pair, 2, fmt1, fmt2, INTENT_PERCEPTUAL, 0);
                        
                        if (hFuzzTrans) {
                            cmsDeleteTransform(hFuzzTrans);
                        }
                    }
                }
            }
            
            // Test linking all profiles together
            if (numProfiles >= 3) {
                cmsHTRANSFORM hAllTrans = cmsCreateMultiprofileTransform(
                    fuzzedProfiles, numProfiles, 
                    TYPE_RGB_8, TYPE_RGB_8, 
                    INTENT_PERCEPTUAL, 0);
                
                if (hAllTrans) {
                    cmsDeleteTransform(hAllTrans);
                }
            }
        }
        
        // Clean up fuzzed profiles
        for (int i = 0; i < 4; i++) {
            if (fuzzedProfiles[i]) {
                cmsCloseProfile(fuzzedProfiles[i]);
            }
        }
    }

    // Test 8: Stress test profile linking with extreme parameters
    if (size >= 32) {
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        
        if (hsRGB && hLab) {
            // Test with extreme number of profiles (within reason)
            int chainLength = (data[0] % 8) + 2; // 2-9 profiles
            cmsHPROFILE* longChain = malloc(chainLength * sizeof(cmsHPROFILE));
            
            if (longChain) {
                // Fill chain alternating between sRGB and Lab
                for (int i = 0; i < chainLength; i++) {
                    longChain[i] = (i % 2 == 0) ? hsRGB : hLab;
                }
                
                cmsHTRANSFORM hLongTrans = cmsCreateMultiprofileTransform(
                    longChain, chainLength,
                    TYPE_RGB_8, TYPE_RGB_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hLongTrans) {
                    // Test the long chain
                    uint8_t input[3] = {data[1], data[2], data[3]};
                    uint8_t output[3];
                    cmsDoTransform(hLongTrans, input, output, 1);
                    cmsDeleteTransform(hLongTrans);
                }
                
                free(longChain);
            }
            
            // Test incompatible profile chains
            cmsHPROFILE cmyk = cmsCreateInkLimitingDeviceLink(hsRGB, 100.0);
            if (cmyk) {
                // Try to link incompatible profiles
                cmsHPROFILE incompatible[3] = {hsRGB, cmyk, hLab};
                cmsHTRANSFORM hIncompat = cmsCreateMultiprofileTransform(
                    incompatible, 3,
                    TYPE_RGB_8, TYPE_Lab_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hIncompat) {
                    cmsDeleteTransform(hIncompat);
                }
                
                cmsCloseProfile(cmyk);
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
    }

    // Test 9: Test extended transform that exercises profile linking
    if (size >= 48) {
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        
        if (hsRGB && hLab) {
            cmsHPROFILE profiles[2] = {hsRGB, hLab};
            cmsUInt32Number intents[2] = {INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC};
            cmsUInt32Number inputFormats[2] = {TYPE_RGB_8, TYPE_Lab_8};
            cmsUInt32Number outputFormats[2] = {TYPE_Lab_8, TYPE_RGB_8};
            cmsColorSpaceSignature outputSpaces[2] = {cmsSigLabData, cmsSigRgbData};
            cmsBool bpc[2] = {FALSE, TRUE};
            
            // Extract flags from fuzz data
            cmsUInt32Number flags = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
            
            cmsHTRANSFORM hExtended = cmsCreateExtendedTransform(
                NULL, 2, profiles, bpc, intents, inputFormats, outputFormats, outputSpaces, flags);
            
            if (hExtended) {
                uint8_t input[3] = {data[4], data[5], data[6]};
                uint8_t output[3];
                cmsDoTransform(hExtended, input, output, 1);
                cmsDeleteTransform(hExtended);
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
    }

    return 0;
}