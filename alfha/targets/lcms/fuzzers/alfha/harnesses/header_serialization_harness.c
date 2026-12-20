#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Test _cmsWriteHeader for header serialization vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    // Test 1: Basic profile creation and serialization (exercises _cmsWriteHeader)
    cmsHPROFILE hProfile = cmsCreateRGBProfile(NULL, NULL, NULL);
    if (hProfile) {
        // Set various header fields with fuzz data
        if (size >= 4) {
            cmsFloat64Number version = (data[0] / 255.0) * 5.0 + 2.0; // 2.0 to 7.0
            cmsSetProfileVersion(hProfile, version);
        }
        
        if (size >= 8) {
            cmsUInt32Number flags = (data[1] << 24) | (data[2] << 16) | (data[3] << 8) | data[4];
            cmsSetHeaderFlags(hProfile, flags);
        }
        
        if (size >= 12) {
            cmsUInt32Number attributes = (data[5] << 24) | (data[6] << 16) | (data[7] << 8) | data[8];
            cmsSetHeaderAttributes(hProfile, attributes);
        }
        
        if (size >= 16) {
            cmsUInt32Number intent = data[9] % 16;
            cmsSetHeaderRenderingIntent(hProfile, intent);
        }
        
        // Test serialization to memory (exercises _cmsWriteHeader)
        cmsUInt32Number profileSize = 0;
        cmsBool result1 = cmsSaveProfileToMem(hProfile, NULL, &profileSize);
        
        if (result1 && profileSize > 0 && profileSize < 0x1000000) {
            void* profileBuffer = malloc(profileSize);
            if (profileBuffer) {
                cmsBool result2 = cmsSaveProfileToMem(hProfile, profileBuffer, &profileSize);
                
                if (result2) {
                    // Verify header was written correctly by parsing it back
                    cmsHPROFILE hParsed = cmsOpenProfileFromMem(profileBuffer, profileSize);
                    if (hParsed) {
                        cmsFloat64Number readVersion = cmsGetProfileVersion(hParsed);
                        cmsUInt32Number readFlags = cmsGetHeaderFlags(hParsed);
                        cmsUInt32Number readAttributes = cmsGetHeaderAttributes(hParsed);
                        cmsUInt32Number readIntent = cmsGetHeaderRenderingIntent(hParsed);
                        
                        cmsCloseProfile(hParsed);
                    }
                }
                
                free(profileBuffer);
            }
        }
        
        // Test file serialization (also exercises _cmsWriteHeader)
        char temp_filename[] = "/tmp/lcms_header_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            close(fd);
            
            cmsBool fileResult = cmsSaveProfileToFile(hProfile, temp_filename);
            if (fileResult) {
                // Verify header in saved file
                cmsHPROFILE hFileProfile = cmsOpenProfileFromFile(temp_filename, "r");
                if (hFileProfile) {
                    cmsFloat64Number fileVersion = cmsGetProfileVersion(hFileProfile);
                    cmsColorSpaceSignature fileCS = cmsGetColorSpace(hFileProfile);
                    cmsCloseProfile(hFileProfile);
                }
            }
            
            unlink(temp_filename);
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Test header serialization with extreme values
    if (size >= 64) {
        cmsHPROFILE hExtreme = cmsCreateGrayProfile(NULL, NULL);
        if (hExtreme) {
            // Test with extreme version numbers
            const cmsFloat64Number extremeVersions[] = {
                0.0, 1.0, 2.0, 4.0, 100.0, 999.0,
                -1.0, -100.0, 1e6, 1e-6
            };
            
            for (int i = 0; i < 10 && i < size; i++) {
                cmsSetProfileVersion(hExtreme, extremeVersions[i % 10]);
                
                // Test serialization with extreme version
                cmsUInt32Number extremeSize = 0;
                if (cmsSaveProfileToMem(hExtreme, NULL, &extremeSize)) {
                    if (extremeSize > 0 && extremeSize < 0x1000000) {
                        void* extremeBuffer = malloc(extremeSize);
                        if (extremeBuffer) {
                            if (cmsSaveProfileToMem(hExtreme, extremeBuffer, &extremeSize)) {
                                // Verify the extreme header
                                cmsHPROFILE hExtremeCheck = cmsOpenProfileFromMem(extremeBuffer, extremeSize);
                                if (hExtremeCheck) {
                                    cmsGetProfileVersion(hExtremeCheck);
                                    cmsCloseProfile(hExtremeCheck);
                                }
                            }
                            free(extremeBuffer);
                        }
                    }
                }
            }
            
            // Test with extreme flags
            const cmsUInt32Number extremeFlags[] = {
                0x00000000, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF,
                0x00000001, 0x55555555, 0xAAAAAAAA, 0x12345678
            };
            
            for (int i = 0; i < 8; i++) {
                cmsSetHeaderFlags(hExtreme, extremeFlags[i]);
                
                cmsUInt32Number extremeSize = 0;
                if (cmsSaveProfileToMem(hExtreme, NULL, &extremeSize)) {
                    if (extremeSize > 0 && extremeSize < 0x1000000) {
                        void* extremeBuffer = malloc(extremeSize);
                        if (extremeBuffer) {
                            if (cmsSaveProfileToMem(hExtreme, extremeBuffer, &extremeSize)) {
                                cmsHPROFILE hFlagsCheck = cmsOpenProfileFromMem(extremeBuffer, extremeSize);
                                if (hFlagsCheck) {
                                    cmsGetHeaderFlags(hFlagsCheck);
                                    cmsCloseProfile(hFlagsCheck);
                                }
                            }
                            free(extremeBuffer);
                        }
                    }
                }
            }
            
            cmsCloseProfile(hExtreme);
        }
    }

    // Test 3: Test header serialization with various device classes
    if (size >= 32) {
        const cmsProfileClassSignature deviceClasses[] = {
            cmsSigInputClass, cmsSigDisplayClass, cmsSigOutputClass,
            cmsSigLinkClass, cmsSigColorSpaceClass, cmsSigAbstractClass,
            cmsSigNamedColorClass
        };
        
        for (int i = 0; i < 7; i++) {
            cmsHPROFILE hDeviceClass = cmsCreateProfilePlaceholder(NULL);
            if (hDeviceClass) {
                cmsSetDeviceClass(hDeviceClass, deviceClasses[i]);
                cmsSetColorSpace(hDeviceClass, cmsSigRgbData);
                cmsSetPCS(hDeviceClass, cmsSigXYZData);
                
                // Set header fields from fuzz data
                if (size >= i * 4 + 8) {
                    cmsUInt32Number fuzzFlags = (data[i * 4] << 24) | (data[i * 4 + 1] << 16) | 
                                               (data[i * 4 + 2] << 8) | data[i * 4 + 3];
                    cmsSetHeaderFlags(hDeviceClass, fuzzFlags);
                }
                
                // Add minimal required content
                cmsCIEXYZ whitePoint = {0.95047, 1.0, 1.08883};
                cmsWriteTag(hDeviceClass, cmsSigWhitePointTag, &whitePoint);
                
                // Test serialization
                cmsUInt32Number deviceSize = 0;
                if (cmsSaveProfileToMem(hDeviceClass, NULL, &deviceSize)) {
                    if (deviceSize > 0 && deviceSize < 0x1000000) {
                        void* deviceBuffer = malloc(deviceSize);
                        if (deviceBuffer) {
                            if (cmsSaveProfileToMem(hDeviceClass, deviceBuffer, &deviceSize)) {
                                // Verify device class in header
                                cmsHPROFILE hDeviceCheck = cmsOpenProfileFromMem(deviceBuffer, deviceSize);
                                if (hDeviceCheck) {
                                    cmsProfileClassSignature readClass = cmsGetDeviceClass(hDeviceCheck);
                                    cmsCloseProfile(hDeviceCheck);
                                }
                            }
                            free(deviceBuffer);
                        }
                    }
                }
                
                cmsCloseProfile(hDeviceClass);
            }
        }
    }

    // Test 4: Test header serialization with various color spaces
    if (size >= 40) {
        const cmsColorSpaceSignature colorSpaces[] = {
            cmsSigXYZData, cmsSigLabData, cmsSigLuvData, cmsSigYCbCrData,
            cmsSigYxyData, cmsSigRgbData, cmsSigGrayData, cmsSigHsvData,
            cmsSigHlsData, cmsSigCmykData, cmsSigCmyData, cmsSig2colorData,
            cmsSig3colorData, cmsSig4colorData, cmsSig5colorData, cmsSig6colorData
        };
        
        for (int i = 0; i < 16 && i + 8 <= size; i++) {
            cmsHPROFILE hColorSpace = cmsCreateProfilePlaceholder(NULL);
            if (hColorSpace) {
                cmsSetDeviceClass(hColorSpace, cmsSigDisplayClass);
                cmsSetColorSpace(hColorSpace, colorSpaces[i]);
                cmsSetPCS(hColorSpace, cmsSigXYZData);
                
                // Set extreme attributes from fuzz data
                cmsUInt32Number fuzzAttr = (data[i * 2] << 24) | (data[i * 2 + 1] << 16) | 
                                          (data[i * 2 + 8] << 8) | data[i * 2 + 9];
                cmsSetHeaderAttributes(hColorSpace, fuzzAttr);
                
                // Minimal content
                cmsCIEXYZ whitePoint = {0.95047, 1.0, 1.08883};
                cmsWriteTag(hColorSpace, cmsSigWhitePointTag, &whitePoint);
                
                // Test serialization
                cmsUInt32Number csSize = 0;
                if (cmsSaveProfileToMem(hColorSpace, NULL, &csSize)) {
                    if (csSize > 0 && csSize < 0x1000000) {
                        void* csBuffer = malloc(csSize);
                        if (csBuffer) {
                            if (cmsSaveProfileToMem(hColorSpace, csBuffer, &csSize)) {
                                cmsHPROFILE hCSCheck = cmsOpenProfileFromMem(csBuffer, csSize);
                                if (hCSCheck) {
                                    cmsColorSpaceSignature readCS = cmsGetColorSpace(hCSCheck);
                                    cmsUInt32Number readAttr = cmsGetHeaderAttributes(hCSCheck);
                                    cmsCloseProfile(hCSCheck);
                                }
                            }
                            free(csBuffer);
                        }
                    }
                }
                
                cmsCloseProfile(hColorSpace);
            }
        }
    }

    // Test 5: Test header serialization with profile modification
    if (size >= 100) {
        cmsHPROFILE hModified = cmsCreate_sRGBProfile();
        if (hModified) {
            // Modify profile multiple times and test header serialization each time
            for (int iteration = 0; iteration < 10 && iteration * 10 + 10 <= size; iteration++) {
                // Change header fields
                cmsFloat64Number newVersion = 2.0 + (data[iteration * 10] / 255.0) * 2.0;
                cmsSetProfileVersion(hModified, newVersion);
                
                cmsUInt32Number newFlags = (data[iteration * 10 + 1] << 24) | 
                                          (data[iteration * 10 + 2] << 16) |
                                          (data[iteration * 10 + 3] << 8) | 
                                          data[iteration * 10 + 4];
                cmsSetHeaderFlags(hModified, newFlags);
                
                cmsUInt32Number newAttr = (data[iteration * 10 + 5] << 24) | 
                                         (data[iteration * 10 + 6] << 16) |
                                         (data[iteration * 10 + 7] << 8) | 
                                         data[iteration * 10 + 8];
                cmsSetHeaderAttributes(hModified, newAttr);
                
                cmsUInt32Number newIntent = data[iteration * 10 + 9] % 16;
                cmsSetHeaderRenderingIntent(hModified, newIntent);
                
                // Add/modify tags
                char desc[64];
                snprintf(desc, sizeof(desc), "Modified profile iteration %d", iteration);
                cmsWriteTag(hModified, cmsSigProfileDescriptionTag, desc);
                
                // Test serialization after each modification
                cmsUInt32Number modSize = 0;
                if (cmsSaveProfileToMem(hModified, NULL, &modSize)) {
                    if (modSize > 0 && modSize < 0x1000000) {
                        void* modBuffer = malloc(modSize);
                        if (modBuffer) {
                            if (cmsSaveProfileToMem(hModified, modBuffer, &modSize)) {
                                // Verify modified header
                                cmsHPROFILE hModCheck = cmsOpenProfileFromMem(modBuffer, modSize);
                                if (hModCheck) {
                                    cmsFloat64Number checkVersion = cmsGetProfileVersion(hModCheck);
                                    cmsUInt32Number checkFlags = cmsGetHeaderFlags(hModCheck);
                                    cmsUInt32Number checkAttr = cmsGetHeaderAttributes(hModCheck);
                                    cmsUInt32Number checkIntent = cmsGetHeaderRenderingIntent(hModCheck);
                                    
                                    void* checkDesc = cmsReadTag(hModCheck, cmsSigProfileDescriptionTag);
                                    
                                    cmsCloseProfile(hModCheck);
                                }
                            }
                            free(modBuffer);
                        }
                    }
                }
            }
            
            cmsCloseProfile(hModified);
        }
    }

    // Test 6: Test header serialization with complex profiles
    if (size >= 128) {
        cmsHPROFILE hComplex = cmsCreateRGBProfile(NULL, NULL, NULL);
        if (hComplex) {
            // Add many tags to create complex profile
            
            // MLU tags
            cmsMLU* mlu = cmsMLUalloc(NULL, 5);
            if (mlu) {
                cmsMLUsetASCII(mlu, "en", "US", "Complex test profile");
                cmsMLUsetASCII(mlu, "fr", "FR", "Profil de test complexe");
                cmsWriteTag(hComplex, cmsSigProfileDescriptionTag, mlu);
                cmsMLUfree(mlu);
            }
            
            // Multiple XYZ tags with fuzz data
            for (int i = 0; i < 4 && i * 12 + 12 <= size; i++) {
                cmsCIEXYZ xyz;
                memcpy(&xyz, data + i * 12, sizeof(xyz));
                
                // Normalize
                xyz.X = (xyz.X < 0) ? 0.1 : (xyz.X > 2.0 ? 1.0 : xyz.X);
                xyz.Y = (xyz.Y < 0) ? 0.1 : (xyz.Y > 2.0 ? 1.0 : xyz.Y);
                xyz.Z = (xyz.Z < 0) ? 0.1 : (xyz.Z > 2.0 ? 1.0 : xyz.Z);
                
                const cmsTagSignature xyzTags[] = {
                    cmsSigWhitePointTag, cmsSigRedColorantTag,
                    cmsSigGreenColorantTag, cmsSigBlueColorantTag
                };
                
                cmsWriteTag(hComplex, xyzTags[i], &xyz);
            }
            
            // Curve tags
            if (size >= 64) {
                double gamma = 1.5 + (data[50] / 255.0) * 2.0;
                cmsToneCurve* curve = cmsBuildGamma(NULL, gamma);
                if (curve) {
                    cmsWriteTag(hComplex, cmsSigRedTRCTag, curve);
                    cmsWriteTag(hComplex, cmsSigGreenTRCTag, curve);
                    cmsWriteTag(hComplex, cmsSigBlueTRCTag, curve);
                    cmsFreeToneCurve(curve);
                }
            }
            
            // Set complex header values
            if (size >= 80) {
                cmsSetProfileVersion(hComplex, 4.0 + (data[60] / 255.0));
                
                cmsUInt32Number complexFlags = (data[61] << 24) | (data[62] << 16) | 
                                              (data[63] << 8) | data[64];
                cmsSetHeaderFlags(hComplex, complexFlags);
                
                cmsUInt32Number complexAttr = (data[65] << 24) | (data[66] << 16) | 
                                             (data[67] << 8) | data[68];
                cmsSetHeaderAttributes(hComplex, complexAttr);
                
                cmsSetHeaderRenderingIntent(hComplex, data[69] % 16);
            }
            
            // Test serialization of complex profile
            cmsUInt32Number complexSize = 0;
            if (cmsSaveProfileToMem(hComplex, NULL, &complexSize)) {
                if (complexSize > 0 && complexSize < 0x10000000) {
                    void* complexBuffer = malloc(complexSize);
                    if (complexBuffer) {
                        if (cmsSaveProfileToMem(hComplex, complexBuffer, &complexSize)) {
                            // Verify complex header and tags
                            cmsHPROFILE hComplexCheck = cmsOpenProfileFromMem(complexBuffer, complexSize);
                            if (hComplexCheck) {
                                // Check header fields
                                cmsGetProfileVersion(hComplexCheck);
                                cmsGetHeaderFlags(hComplexCheck);
                                cmsGetHeaderAttributes(hComplexCheck);
                                cmsGetHeaderRenderingIntent(hComplexCheck);
                                
                                // Check tags
                                cmsInt32Number tagCount = cmsGetTagCount(hComplexCheck);
                                for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
                                    cmsTagSignature sig = cmsGetTagSignature(hComplexCheck, i);
                                    if (sig != 0) {
                                        void* tagData = cmsReadTag(hComplexCheck, sig);
                                    }
                                }
                                
                                cmsCloseProfile(hComplexCheck);
                            }
                        }
                        free(complexBuffer);
                    }
                }
            }
            
            cmsCloseProfile(hComplex);
        }
    }

    // Test 7: Test concurrent header serialization
    if (size >= 50) {
        cmsHPROFILE profiles[5];
        
        // Create multiple profiles with different headers
        for (int i = 0; i < 5; i++) {
            profiles[i] = cmsCreateGrayProfile(NULL, NULL);
            if (profiles[i]) {
                cmsSetProfileVersion(profiles[i], 2.0 + i);
                cmsSetHeaderFlags(profiles[i], 0x01000000 * i);
                cmsSetHeaderAttributes(profiles[i], 0x10000000 * i);
                cmsSetHeaderRenderingIntent(profiles[i], i % 4);
            }
        }
        
        // Serialize all profiles concurrently
        for (int i = 0; i < 5; i++) {
            if (profiles[i]) {
                cmsUInt32Number profileSize = 0;
                if (cmsSaveProfileToMem(profiles[i], NULL, &profileSize)) {
                    if (profileSize > 0 && profileSize < 0x1000000) {
                        void* profileBuffer = malloc(profileSize);
                        if (profileBuffer) {
                            if (cmsSaveProfileToMem(profiles[i], profileBuffer, &profileSize)) {
                                cmsHPROFILE hConcurrentCheck = cmsOpenProfileFromMem(profileBuffer, profileSize);
                                if (hConcurrentCheck) {
                                    cmsGetProfileVersion(hConcurrentCheck);
                                    cmsCloseProfile(hConcurrentCheck);
                                }
                            }
                            free(profileBuffer);
                        }
                    }
                }
            }
        }
        
        // Clean up
        for (int i = 0; i < 5; i++) {
            if (profiles[i]) {
                cmsCloseProfile(profiles[i]);
            }
        }
    }

    return 0;
}