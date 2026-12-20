#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test AllocEmptyTransform, GetXFormColorSpaces for memory management and type confusion vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic transform creation that exercises AllocEmptyTransform internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Create various transforms that exercise memory allocation
        cmsHPROFILE hsRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        cmsHPROFILE hXYZ = cmsCreateXYZProfile();
        cmsHPROFILE hGray = cmsCreateGrayProfile(NULL, NULL);
        
        if (hsRGB && hLab && hXYZ && hGray) {
            cmsColorSpaceSignature inputCS = cmsGetColorSpace(hProfile);
            cmsUInt32Number inputFormat = TYPE_RGB_8;
            
            // Determine appropriate input format based on color space
            switch (inputCS) {
                case cmsSigRgbData: inputFormat = TYPE_RGB_8; break;
                case cmsSigCmykData: inputFormat = TYPE_CMYK_8; break;
                case cmsSigLabData: inputFormat = TYPE_Lab_8; break;
                case cmsSigXYZData: inputFormat = TYPE_XYZ_16; break;
                case cmsSigGrayData: inputFormat = TYPE_GRAY_8; break;
                default: inputFormat = TYPE_RGB_8; break;
            }
            
            // Test various transform combinations (exercises AllocEmptyTransform)
            
            // Test 1.1: Simple transforms
            cmsHTRANSFORM hTrans1 = cmsCreateTransform(hProfile, inputFormat, hsRGB, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            if (hTrans1) {
                cmsDeleteTransform(hTrans1);
            }
            
            // Test 1.2: Different intents
            const cmsUInt32Number intents[] = {
                INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC,
                INTENT_SATURATION, INTENT_ABSOLUTE_COLORIMETRIC
            };
            
            for (int i = 0; i < 4; i++) {
                cmsHTRANSFORM hTransIntent = cmsCreateTransform(hProfile, inputFormat, hsRGB, TYPE_RGB_8, intents[i], 0);
                if (hTransIntent) {
                    cmsDeleteTransform(hTransIntent);
                }
            }
            
            // Test 1.3: Different flags (exercises different allocation paths)
            const cmsUInt32Number flags[] = {
                0, cmsFLAGS_NOCACHE, cmsFLAGS_NOOPTIMIZE,
                cmsFLAGS_BLACKPOINTCOMPENSATION, cmsFLAGS_GAMUTCHECK,
                cmsFLAGS_HIGHRESPRECALC, cmsFLAGS_LOWRESPRECALC,
                cmsFLAGS_NOCACHE | cmsFLAGS_NOOPTIMIZE,
                cmsFLAGS_BLACKPOINTCOMPENSATION | cmsFLAGS_GAMUTCHECK
            };
            
            for (int i = 0; i < 9; i++) {
                cmsHTRANSFORM hTransFlag = cmsCreateTransform(hProfile, inputFormat, hsRGB, TYPE_RGB_8, INTENT_PERCEPTUAL, flags[i]);
                if (hTransFlag) {
                    cmsDeleteTransform(hTransFlag);
                }
            }
            
            // Test 1.4: Multiprofile transforms (exercises more complex allocation)
            cmsHPROFILE profiles2[2] = {hProfile, hsRGB};
            cmsHTRANSFORM hMulti2 = cmsCreateMultiprofileTransform(profiles2, 2, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            if (hMulti2) {
                cmsDeleteTransform(hMulti2);
            }
            
            cmsHPROFILE profiles3[3] = {hProfile, hLab, hsRGB};
            cmsHTRANSFORM hMulti3 = cmsCreateMultiprofileTransform(profiles3, 3, inputFormat, TYPE_RGB_8, INTENT_PERCEPTUAL, 0);
            if (hMulti3) {
                cmsDeleteTransform(hMulti3);
            }
            
            // Test 1.5: Extended transforms (exercises GetXFormColorSpaces)
            cmsHPROFILE extProfiles[2] = {hProfile, hsRGB};
            cmsBool bpc[2] = {FALSE, TRUE};
            cmsUInt32Number extIntents[2] = {INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC};
            cmsUInt32Number extInputFormats[2] = {inputFormat, TYPE_RGB_8};
            cmsUInt32Number extOutputFormats[2] = {TYPE_RGB_8, TYPE_RGB_8};
            cmsColorSpaceSignature extOutputSpaces[2] = {cmsSigRgbData, cmsSigRgbData};
            
            cmsHTRANSFORM hExtended = cmsCreateExtendedTransform(NULL, 2, extProfiles, bpc, extIntents, extInputFormats, extOutputFormats, extOutputSpaces, 0);
            if (hExtended) {
                cmsDeleteTransform(hExtended);
            }
        }
        
        if (hsRGB) cmsCloseProfile(hsRGB);
        if (hLab) cmsCloseProfile(hLab);
        if (hXYZ) cmsCloseProfile(hXYZ);
        if (hGray) cmsCloseProfile(hGray);
        cmsCloseProfile(hProfile);
    }

    // Test 2: Test transform creation with extreme parameters
    if (size >= 128) {
        cmsHPROFILE hExtreme1 = cmsCreate_sRGBProfile();
        cmsHPROFILE hExtreme2 = cmsCreateLab4Profile(NULL);
        
        if (hExtreme1 && hExtreme2) {
            // Test with extreme format combinations that might cause type confusion
            
            const cmsUInt32Number extremeFormats[] = {
                TYPE_GRAY_8, TYPE_GRAY_16, TYPE_GRAYA_8, TYPE_GRAYA_16,
                TYPE_RGB_8, TYPE_RGB_16, TYPE_RGBA_8, TYPE_RGBA_16,
                TYPE_ARGB_8, TYPE_ARGB_16, TYPE_BGR_8, TYPE_BGR_16,
                TYPE_BGRA_8, TYPE_BGRA_16, TYPE_ABGR_8, TYPE_ABGR_16,
                TYPE_CMYK_8, TYPE_CMYK_16, TYPE_CMYKA_8, TYPE_CMYKA_16,
                TYPE_Lab_8, TYPE_Lab_16, TYPE_XYZ_16, TYPE_Yxy_16,
                TYPE_HSV_8, TYPE_HSV_16, TYPE_HLS_8, TYPE_HLS_16,
                TYPE_YUV_8, TYPE_YUV_16, TYPE_YCbCr_8, TYPE_YCbCr_16
            };
            
            // Test combinations that might expose GetXFormColorSpaces issues
            for (int i = 0; i < 10 && i < sizeof(extremeFormats) / sizeof(extremeFormats[0]); i++) {
                for (int j = 0; j < 10 && j < sizeof(extremeFormats) / sizeof(extremeFormats[0]); j++) {
                    cmsHTRANSFORM hExtremeTransform = cmsCreateTransform(
                        hExtreme1, extremeFormats[i], 
                        hExtreme2, extremeFormats[j], 
                        INTENT_PERCEPTUAL, 0);
                    
                    if (hExtremeTransform) {
                        // Test the transform with minimal data
                        uint8_t input[64] = {0};
                        uint8_t output[64] = {0};
                        
                        // Fill input with fuzz data
                        for (int k = 0; k < 64 && k < size; k++) {
                            input[k] = data[k];
                        }
                        
                        cmsDoTransform(hExtremeTransform, input, output, 1);
                        cmsDeleteTransform(hExtremeTransform);
                    }
                }
            }
        }
        
        if (hExtreme1) cmsCloseProfile(hExtreme1);
        if (hExtreme2) cmsCloseProfile(hExtreme2);
    }

    // Test 3: Test transform allocation failure scenarios
    if (size >= 64) {
        cmsHPROFILE hMem1 = cmsCreate_sRGBProfile();
        cmsHPROFILE hMem2 = cmsCreateLab4Profile(NULL);
        
        if (hMem1 && hMem2) {
            // Test creating many transforms to stress memory allocation
            const int maxTransforms = 50;
            cmsHTRANSFORM transforms[maxTransforms];
            int createdCount = 0;
            
            for (int i = 0; i < maxTransforms; i++) {
                transforms[i] = cmsCreateTransform(hMem1, TYPE_RGB_8, hMem2, TYPE_Lab_8, INTENT_PERCEPTUAL, 0);
                if (transforms[i]) {
                    createdCount++;
                } else {
                    break;
                }
            }
            
            // Clean up all created transforms
            for (int i = 0; i < createdCount; i++) {
                cmsDeleteTransform(transforms[i]);
            }
        }
        
        if (hMem1) cmsCloseProfile(hMem1);
        if (hMem2) cmsCloseProfile(hMem2);
    }

    // Test 4: Test transform creation with crafted profiles
    if (size >= 512) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create a profile with specific characteristics to stress transform allocation
            
            // Basic header
            crafted_data[0] = (size >> 24) & 0xFF;
            crafted_data[1] = (size >> 16) & 0xFF;
            crafted_data[2] = (size >> 8) & 0xFF;
            crafted_data[3] = size & 0xFF;
            
            // Test different device classes
            const char* deviceClasses[] = {"mntr", "prtr", "scnr", "link", "spac", "abst", "nmcl"};
            const char* colorSpaces[] = {"RGB ", "CMYK", "Lab ", "XYZ ", "GRAY"};
            
            for (int dc = 0; dc < 7 && dc < size; dc++) {
                for (int cs = 0; cs < 5 && cs * 7 + dc < size; cs++) {
                    memcpy(crafted_data + 12, deviceClasses[dc], 4);
                    memcpy(crafted_data + 16, colorSpaces[cs], 4);
                    memcpy(crafted_data + 20, "XYZ ", 4); // PCS
                    
                    cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                    if (hCrafted) {
                        cmsHPROFILE hStandard = cmsCreate_sRGBProfile();
                        if (hStandard) {
                            // Try to create transform with crafted profile
                            cmsColorSpaceSignature craftedCS = cmsGetColorSpace(hCrafted);
                            cmsUInt32Number craftedFormat = TYPE_RGB_8;
                            
                            switch (craftedCS) {
                                case cmsSigRgbData: craftedFormat = TYPE_RGB_8; break;
                                case cmsSigCmykData: craftedFormat = TYPE_CMYK_8; break;
                                case cmsSigLabData: craftedFormat = TYPE_Lab_8; break;
                                case cmsSigXYZData: craftedFormat = TYPE_XYZ_16; break;
                                case cmsSigGrayData: craftedFormat = TYPE_GRAY_8; break;
                                default: craftedFormat = TYPE_RGB_8; break;
                            }
                            
                            cmsHTRANSFORM hCraftedTransform = cmsCreateTransform(
                                hCrafted, craftedFormat,
                                hStandard, TYPE_RGB_8,
                                INTENT_PERCEPTUAL, 0);
                            
                            if (hCraftedTransform) {
                                cmsDeleteTransform(hCraftedTransform);
                            }
                            
                            cmsCloseProfile(hStandard);
                        }
                        cmsCloseProfile(hCrafted);
                    }
                }
            }
            
            free(crafted_data);
        }
    }

    // Test 5: Test proofing transforms (exercises advanced allocation)
    if (size >= 100) {
        cmsHPROFILE hInput = cmsCreate_sRGBProfile();
        cmsHPROFILE hOutput = cmsCreateLab4Profile(NULL);
        cmsHPROFILE hProof = cmsCreate_sRGBProfile(); // Use as proof profile
        
        if (hInput && hOutput && hProof) {
            // Test proofing transform creation
            cmsHTRANSFORM hProofTransform = cmsCreateProofingTransform(
                hInput, TYPE_RGB_8,
                hOutput, TYPE_Lab_8,
                hProof,
                INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC,
                cmsFLAGS_GAMUTCHECK);
            
            if (hProofTransform) {
                // Test the proofing transform
                uint8_t rgb[3] = {data[0], data[1], data[2]};
                uint8_t lab[3];
                cmsDoTransform(hProofTransform, rgb, lab, 1);
                cmsDeleteTransform(hProofTransform);
            }
            
            // Test with different proofing intents
            const cmsUInt32Number proofIntents[] = {
                INTENT_PERCEPTUAL, INTENT_RELATIVE_COLORIMETRIC,
                INTENT_SATURATION, INTENT_ABSOLUTE_COLORIMETRIC
            };
            
            for (int i = 0; i < 4; i++) {
                cmsHTRANSFORM hProofIntent = cmsCreateProofingTransform(
                    hInput, TYPE_RGB_8,
                    hOutput, TYPE_Lab_8,
                    hProof,
                    INTENT_PERCEPTUAL, proofIntents[i],
                    0);
                
                if (hProofIntent) {
                    cmsDeleteTransform(hProofIntent);
                }
            }
        }
        
        if (hInput) cmsCloseProfile(hInput);
        if (hOutput) cmsCloseProfile(hOutput);
        if (hProof) cmsCloseProfile(hProof);
    }

    // Test 6: Test transform creation with mismatched color spaces
    if (size >= 32) {
        cmsHPROFILE hRGB = cmsCreate_sRGBProfile();
        cmsHPROFILE hCMYK = cmsCreateInkLimitingDeviceLink(hRGB, 100.0);
        cmsHPROFILE hLab = cmsCreateLab4Profile(NULL);
        cmsHPROFILE hGray = cmsCreateGrayProfile(NULL, NULL);
        
        if (hRGB && hCMYK && hLab && hGray) {
            // Test type confusion with mismatched profiles and formats
            const struct {
                cmsHPROFILE profile;
                cmsUInt32Number format;
                const char* name;
            } mismatchTests[] = {
                {hRGB, TYPE_CMYK_8, "RGB profile with CMYK format"},
                {hCMYK, TYPE_RGB_8, "CMYK profile with RGB format"},
                {hLab, TYPE_GRAY_8, "Lab profile with Gray format"},
                {hGray, TYPE_RGB_8, "Gray profile with RGB format"},
                {hRGB, TYPE_Lab_8, "RGB profile with Lab format"},
                {hLab, TYPE_CMYK_8, "Lab profile with CMYK format"}
            };
            
            for (int i = 0; i < 6; i++) {
                for (int j = 0; j < 6; j++) {
                    if (i != j) { // Different input and output
                        cmsHTRANSFORM hMismatch = cmsCreateTransform(
                            mismatchTests[i].profile, mismatchTests[i].format,
                            mismatchTests[j].profile, mismatchTests[j].format,
                            INTENT_PERCEPTUAL, 0);
                        
                        if (hMismatch) {
                            // If transform was created despite mismatch, test it carefully
                            uint8_t input[16] = {0};
                            uint8_t output[16] = {0};
                            
                            for (int k = 0; k < 16 && k < size; k++) {
                                input[k] = data[k];
                            }
                            
                            cmsDoTransform(hMismatch, input, output, 1);
                            cmsDeleteTransform(hMismatch);
                        }
                    }
                }
            }
        }
        
        if (hRGB) cmsCloseProfile(hRGB);
        if (hCMYK) cmsCloseProfile(hCMYK);
        if (hLab) cmsCloseProfile(hLab);
        if (hGray) cmsCloseProfile(hGray);
    }

    // Test 7: Test transform creation with threaded contexts
    if (size >= 64) {
        cmsContext ctx1 = cmsCreateContext(NULL, NULL);
        cmsContext ctx2 = cmsCreateContext(NULL, NULL);
        
        if (ctx1 && ctx2) {
            cmsHPROFILE hCtx1 = cmsCreate_sRGBProfileTHR(ctx1);
            cmsHPROFILE hCtx2 = cmsCreateLab4ProfileTHR(ctx2, NULL);
            
            if (hCtx1 && hCtx2) {
                // Test cross-context transform creation
                cmsHTRANSFORM hCtxTransform = cmsCreateTransformTHR(ctx1,
                    hCtx1, TYPE_RGB_8,
                    hCtx2, TYPE_Lab_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hCtxTransform) {
                    cmsDeleteTransform(hCtxTransform);
                }
                
                // Test with different contexts
                cmsHTRANSFORM hCtxTransform2 = cmsCreateTransformTHR(ctx2,
                    hCtx1, TYPE_RGB_8,
                    hCtx2, TYPE_Lab_8,
                    INTENT_PERCEPTUAL, 0);
                
                if (hCtxTransform2) {
                    cmsDeleteTransform(hCtxTransform2);
                }
            }
            
            if (hCtx1) cmsCloseProfile(hCtx1);
            if (hCtx2) cmsCloseProfile(hCtx2);
        }
        
        if (ctx1) cmsDeleteContext(ctx1);
        if (ctx2) cmsDeleteContext(ctx2);
    }

    return 0;
}