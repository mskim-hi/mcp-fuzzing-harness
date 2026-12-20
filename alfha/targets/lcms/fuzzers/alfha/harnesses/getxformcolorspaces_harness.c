#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test GetXFormColorSpaces for type confusion and colorspace validation vulnerabilities
// Note: This function may be internal, so we'll test it through transform creation pathways
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0; // Need minimum size for profile data
    }

    // Test 1: Create profiles with various colorspace combinations
    cmsHPROFILE hProfile1 = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile1) {
        return 0;
    }

    cmsColorSpaceSignature inputCS = cmsGetColorSpace(hProfile1);
    cmsColorSpaceSignature outputCS;
    
    // Test various output colorspace combinations
    cmsHPROFILE outputProfiles[8];
    cmsColorSpaceSignature targetSpaces[8];
    int profileCount = 0;
    
    // Create different output profiles to test colorspace validation
    outputProfiles[profileCount] = cmsCreate_sRGBProfile();
    targetSpaces[profileCount++] = cmsSigRgbData;
    
    outputProfiles[profileCount] = cmsCreateLab4Profile(NULL);
    targetSpaces[profileCount++] = cmsSigLabData;
    
    outputProfiles[profileCount] = cmsCreateXYZProfile();
    targetSpaces[profileCount++] = cmsSigXYZData;
    
    // Create CMYK profile if we have enough data
    if (size >= 256) {
        cmsCIExyY whitePoint = {0.3127, 0.3290, 1.0};
        cmsCIExyYTRIPLE primaries = {
            {0.64, 0.33, 1.0}, {0.30, 0.60, 1.0}, {0.15, 0.06, 1.0}
        };
        
        outputProfiles[profileCount] = cmsCreateRGBProfile(&whitePoint, &primaries, NULL);
        if (outputProfiles[profileCount]) {
            targetSpaces[profileCount++] = cmsSigRgbData;
        }
    }
    
    // Create Gray profile
    outputProfiles[profileCount] = cmsCreateGrayProfile(cmsD50_xyY(), cmsBuildGamma(NULL, 2.2));
    if (outputProfiles[profileCount]) {
        targetSpaces[profileCount++] = cmsSigGrayData;
    }

    // Test 2: Transform creation with various format combinations
    for (int i = 0; i < profileCount; i++) {
        if (!outputProfiles[i]) continue;
        
        outputCS = cmsGetColorSpace(outputProfiles[i]);
        
        // Test different data format combinations
        cmsUInt32Number inputFormats[] = {
            TYPE_RGB_8, TYPE_RGB_16, TYPE_RGB_FLT,
            TYPE_RGBA_8, TYPE_RGBA_16, TYPE_RGBA_FLT,
            TYPE_BGR_8, TYPE_BGR_16,
            TYPE_CMYK_8, TYPE_CMYK_16, TYPE_CMYK_FLT,
            TYPE_Lab_8, TYPE_Lab_16, TYPE_Lab_FLT,
            TYPE_XYZ_16, TYPE_XYZ_FLT,
            TYPE_GRAY_8, TYPE_GRAY_16, TYPE_GRAY_FLT,
            TYPE_HSV_8, TYPE_HSV_16, TYPE_HSV_FLT,
            TYPE_HLS_8, TYPE_HLS_16, TYPE_HLS_FLT,
            TYPE_Luv_8, TYPE_Luv_16, TYPE_Luv_FLT,
            TYPE_YCbCr_8, TYPE_YCbCr_16,
            TYPE_YUV_8, TYPE_YUV_16,
            0
        };
        
        cmsUInt32Number outputFormats[] = {
            TYPE_RGB_8, TYPE_RGB_16, TYPE_RGB_FLT,
            TYPE_RGBA_8, TYPE_RGBA_16,
            TYPE_BGR_8, TYPE_BGR_16,
            TYPE_CMYK_8, TYPE_CMYK_16,
            TYPE_Lab_8, TYPE_Lab_16,
            TYPE_XYZ_16, TYPE_XYZ_FLT,
            TYPE_GRAY_8, TYPE_GRAY_16,
            TYPE_HSV_8, TYPE_HSV_16,
            TYPE_HLS_8, TYPE_HLS_16,
            0
        };
        
        // Try various input format combinations
        for (int inf = 0; inputFormats[inf] != 0 && inf < 15; inf++) {
            for (int outf = 0; outputFormats[outf] != 0 && outf < 10; outf++) {
                cmsHTRANSFORM hTransform = cmsCreateTransform(
                    hProfile1, inputFormats[inf],
                    outputProfiles[i], outputFormats[outf],
                    INTENT_PERCEPTUAL, 0
                );
                
                if (hTransform) {
                    // Test the transform with sample data
                    uint8_t inputData[64] = {0}; // Large enough for most formats
                    uint8_t outputData[64] = {0};
                    
                    // Fill with test pattern based on fuzzer data
                    for (int d = 0; d < 64 && d < (int)size; d++) {
                        inputData[d] = data[d];
                    }
                    
                    // Perform transform - this exercises GetXFormColorSpaces internally
                    cmsDoTransform(hTransform, inputData, outputData, 1);
                    
                    // Test edge case: transform multiple pixels
                    if (size >= 192) {
                        uint8_t multiInput[192];
                        uint8_t multiOutput[192];
                        memcpy(multiInput, data, 192);
                        
                        cmsDoTransform(hTransform, multiInput, multiOutput, 8); // 8 pixels
                    }
                    
                    cmsDeleteTransform(hTransform);
                }
            }
        }
    }

    // Test 3: Multi-profile transforms (stress test colorspace validation)
    if (profileCount >= 2 && size >= 256) {
        cmsHPROFILE profiles[4];
        int chainLength = 0;
        
        // Build a profile chain
        profiles[chainLength++] = hProfile1;
        profiles[chainLength++] = outputProfiles[0]; // sRGB
        if (outputProfiles[1]) {
            profiles[chainLength++] = outputProfiles[1]; // Lab
        }
        if (outputProfiles[2]) {
            profiles[chainLength++] = outputProfiles[2]; // XYZ
        }
        
        cmsHTRANSFORM multiTransform = cmsCreateMultiprofileTransform(
            profiles, chainLength,
            TYPE_RGB_8, TYPE_RGB_8,
            INTENT_PERCEPTUAL, 0
        );
        
        if (multiTransform) {
            uint8_t chainInput[3] = {(uint8_t)data[0], (uint8_t)data[1], (uint8_t)data[2]};
            uint8_t chainOutput[3];
            
            cmsDoTransform(multiTransform, chainInput, chainOutput, 1);
            
            // Test with array of colors
            uint8_t arrayInput[30]; // 10 RGB pixels
            uint8_t arrayOutput[30];
            for (int p = 0; p < 30 && p < (int)size; p++) {
                arrayInput[p] = data[p];
            }
            
            cmsDoTransform(multiTransform, arrayInput, arrayOutput, 10);
            
            cmsDeleteTransform(multiTransform);
        }
    }

    // Test 4: Extended transform creation with flags
    if (size >= 64) {
        cmsUInt32Number flags[] = {
            0,
            cmsFLAGS_NOCACHE,
            cmsFLAGS_NOOPTIMIZE,
            cmsFLAGS_NULLTRANSFORM,
            cmsFLAGS_GAMUTCHECK,
            cmsFLAGS_SOFTPROOFING,
            cmsFLAGS_BLACKPOINTCOMPENSATION,
            cmsFLAGS_NOWHITEONWHITEFIXUP,
            cmsFLAGS_HIGHRESPRECALC,
            cmsFLAGS_LOWRESPRECALC,
            cmsFLAGS_NOCACHE | cmsFLAGS_NOOPTIMIZE,
            cmsFLAGS_BLACKPOINTCOMPENSATION | cmsFLAGS_NOOPTIMIZE
        };
        
        for (int f = 0; f < 12 && outputProfiles[0]; f++) {
            cmsHTRANSFORM flagTransform = cmsCreateTransform(
                hProfile1, TYPE_RGB_8,
                outputProfiles[0], TYPE_RGB_8,
                INTENT_PERCEPTUAL, flags[f]
            );
            
            if (flagTransform) {
                uint8_t flagInput[12] = {
                    data[0 % size], data[1 % size], data[2 % size],
                    data[3 % size], data[4 % size], data[5 % size],
                    data[6 % size], data[7 % size], data[8 % size],
                    data[9 % size], data[10 % size], data[11 % size]
                };
                uint8_t flagOutput[12];
                
                cmsDoTransform(flagTransform, flagInput, flagOutput, 4);
                cmsDeleteTransform(flagTransform);
            }
        }
    }

    // Test 5: Proofing transforms (complex colorspace validation)
    if (profileCount >= 3 && size >= 128) {
        cmsHTRANSFORM proofTransform = cmsCreateProofingTransform(
            hProfile1, TYPE_RGB_8,
            outputProfiles[0], TYPE_RGB_8,
            outputProfiles[1], // Proofing profile
            INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC,
            cmsFLAGS_SOFTPROOFING | cmsFLAGS_GAMUTCHECK
        );
        
        if (proofTransform) {
            uint8_t proofInput[24]; // 8 RGB pixels
            uint8_t proofOutput[24];
            
            for (int p = 0; p < 24 && p < (int)size; p++) {
                proofInput[p] = data[p];
            }
            
            cmsDoTransform(proofTransform, proofInput, proofOutput, 8);
            
            // Test gamut checking
            cmsUInt16Number alarmCodes[16] = {0xFFFF, 0x0000, 0xFFFF, 0x0000}; // Red/Green pattern
            cmsSetAlarmCodes(alarmCodes);
            
            cmsDoTransform(proofTransform, proofInput, proofOutput, 8);
            
            cmsDeleteTransform(proofTransform);
        }
    }

    // Test 6: Named color profiles and transforms
    if (size >= 512) {
        // Create a named color profile
        cmsHPROFILE namedColorProfile = cmsCreateInkLimitingDeviceLink(cmsSigCmykData, 100.0);
        if (namedColorProfile) {
            cmsHTRANSFORM namedTransform = cmsCreateTransform(
                hProfile1, TYPE_RGB_8,
                namedColorProfile, TYPE_CMYK_8,
                INTENT_PERCEPTUAL, 0
            );
            
            if (namedTransform) {
                uint8_t namedInput[6] = {
                    data[0 % size], data[1 % size], data[2 % size],
                    data[3 % size], data[4 % size], data[5 % size]
                };
                uint8_t namedOutput[8]; // CMYK output
                
                cmsDoTransform(namedTransform, namedInput, namedOutput, 2);
                cmsDeleteTransform(namedTransform);
            }
            
            cmsCloseProfile(namedColorProfile);
        }
    }

    // Test 7: Matrix-shaper profiles (specific colorspace validation path)
    if (size >= 200) {
        cmsCIExyY whitePoint = {0.3127 + (data[0] % 100) * 0.001, 0.3290 + (data[1] % 100) * 0.001, 1.0};
        cmsCIExyYTRIPLE primaries = {
            {0.64 + (data[2] % 50) * 0.001, 0.33 + (data[3] % 50) * 0.001, 1.0},
            {0.30 + (data[4] % 50) * 0.001, 0.60 + (data[5] % 50) * 0.001, 1.0},
            {0.15 + (data[6] % 50) * 0.001, 0.06 + (data[7] % 50) * 0.001, 1.0}
        };
        
        // Clamp values to reasonable ranges
        if (whitePoint.x > 0.4) whitePoint.x = 0.4;
        if (whitePoint.y > 0.4) whitePoint.y = 0.4;
        if (primaries.Red.x > 0.7) primaries.Red.x = 0.7;
        if (primaries.Green.y > 0.7) primaries.Green.y = 0.7;
        
        cmsHPROFILE matrixProfile = cmsCreateRGBProfile(&whitePoint, &primaries, NULL);
        if (matrixProfile) {
            cmsHTRANSFORM matrixTransform = cmsCreateTransform(
                hProfile1, TYPE_RGB_8,
                matrixProfile, TYPE_RGB_8,
                INTENT_PERCEPTUAL, cmsFLAGS_NOOPTIMIZE // Force specific code path
            );
            
            if (matrixTransform) {
                uint8_t matrixInput[15] = {0}; // 5 RGB pixels
                uint8_t matrixOutput[15];
                
                for (int m = 0; m < 15 && m < (int)size; m++) {
                    matrixInput[m] = data[m];
                }
                
                cmsDoTransform(matrixTransform, matrixInput, matrixOutput, 5);
                
                cmsDeleteTransform(matrixTransform);
            }
            
            cmsCloseProfile(matrixProfile);
        }
    }

    // Cleanup
    cmsCloseProfile(hProfile1);
    for (int i = 0; i < profileCount; i++) {
        if (outputProfiles[i]) {
            cmsCloseProfile(outputProfiles[i]);
        }
    }

    return 0;
}