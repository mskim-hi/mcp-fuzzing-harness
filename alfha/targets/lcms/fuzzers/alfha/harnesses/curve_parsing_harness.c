#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Curve_Read and Type_ParametricCurve_Read for curve parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger curve parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain curves
        cmsInt32Number i, n;
        cmsTagSignature sig;
        
        n = cmsGetTagCount(hProfile);
        for (i = 0; i < n && i < 50; i++) { // Limit iterations
            sig = cmsGetTagSignature(hProfile, i);
            
            // These tags commonly contain curve data
            if (sig == cmsSigRedTRCTag || sig == cmsSigGreenTRCTag || sig == cmsSigBlueTRCTag ||
                sig == cmsSigGrayTRCTag || sig == cmsSigRedColorantTag || sig == cmsSigGreenColorantTag ||
                sig == cmsSigBlueColorantTag || sig == cmsSigKTRCTag || sig == cmsSigCyanTRCTag ||
                sig == cmsSigMagentaTRCTag || sig == cmsSigYellowTRCTag || sig == cmsSigBlackTRCTag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                
                // If it's a curve, try to evaluate it
                if (tagData) {
                    cmsToneCurve* curve = (cmsToneCurve*)tagData;
                    
                    // Test curve evaluation at various points
                    cmsUInt16Number testPoints[] = {0, 16383, 32767, 49151, 65535};
                    for (int j = 0; j < 5; j++) {
                        cmsUInt16Number result = cmsEvalToneCurve16(curve, testPoints[j]);
                    }
                    
                    // Test float evaluation
                    cmsFloat32Number testPointsF[] = {0.0f, 0.25f, 0.5f, 0.75f, 1.0f};
                    for (int j = 0; j < 5; j++) {
                        cmsFloat32Number resultF = cmsEvalToneCurveFloat(curve, testPointsF[j]);
                    }
                    
                    // Test curve properties
                    cmsBool isLinear = cmsIsToneCurveLinear(curve);
                    cmsBool isMonotonic = cmsIsToneCurveMonotonic(curve);
                    cmsBool isDescending = cmsIsToneCurveDescending(curve);
                    cmsBool isMultisegment = cmsIsToneCurveMultisegment(curve);
                    
                    // Test parametric curve properties
                    cmsInt32Number paramType = cmsGetToneCurveParametricType(curve);
                    if (paramType >= 0) {
                        cmsFloat64Number gamma = cmsEstimateGamma(curve, 0.01);
                    }
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic curve data to test edge cases
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for 'curv' signatures (curve type)
            for (size_t i = 0; i < size - 12; i++) {
                if (modified_data[i] == 'c' && modified_data[i+1] == 'u' &&
                    modified_data[i+2] == 'r' && modified_data[i+3] == 'v') {
                    
                    // Test 1: Corrupt curve point count (bytes 8-11)
                    if (i + 12 < size) {
                        uint32_t original_count = (modified_data[i+8] << 24) |
                                                (modified_data[i+9] << 16) |
                                                (modified_data[i+10] << 8) |
                                                modified_data[i+11];
                        
                        // Test with extremely large point count
                        modified_data[i+8] = 0xFF;
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test with moderate large point count
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x01;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00; // 65536 points
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                        
                        // Test with zero point count (gamma curve)
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test with 1 point count (gamma curve)
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x01;
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                        
                        // Restore original count
                        modified_data[i+8] = (original_count >> 24) & 0xFF;
                        modified_data[i+9] = (original_count >> 16) & 0xFF;
                        modified_data[i+10] = (original_count >> 8) & 0xFF;
                        modified_data[i+11] = original_count & 0xFF;
                    }
                    
                    break; // Only test first curve found
                }
            }
            
            // Look for 'para' signatures (parametric curve type)
            for (size_t i = 0; i < size - 16; i++) {
                if (modified_data[i] == 'p' && modified_data[i+1] == 'a' &&
                    modified_data[i+2] == 'r' && modified_data[i+3] == 'a') {
                    
                    // Test parametric curve corruptions
                    if (i + 16 < size) {
                        memcpy(modified_data, data, size);
                        
                        // Corrupt function type (bytes 8-9)
                        modified_data[i+8] = 0xFF; // Invalid function type
                        modified_data[i+9] = 0xFF;
                        cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod5) cmsCloseProfile(hMod5);
                        
                        // Test with valid but extreme function types
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x04; // Function type 4 (maximum standard)
                        cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod6) cmsCloseProfile(hMod6);
                        
                        // Corrupt parameter values if there's space
                        if (i + 32 < size) {
                            memcpy(modified_data, data, size);
                            
                            // Set extreme parameter values
                            // Parameters are stored as s15Fixed16Number (4 bytes each)
                            for (int p = 0; p < 4 && i + 16 + p * 4 < size; p++) {
                                // Set to maximum positive value
                                modified_data[i+16+p*4] = 0x7F;
                                modified_data[i+16+p*4+1] = 0xFF;
                                modified_data[i+16+p*4+2] = 0xFF;
                                modified_data[i+16+p*4+3] = 0xFF;
                            }
                            cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod7) cmsCloseProfile(hMod7);
                            
                            // Set to maximum negative value
                            memcpy(modified_data, data, size);
                            for (int p = 0; p < 4 && i + 16 + p * 4 < size; p++) {
                                modified_data[i+16+p*4] = 0x80;
                                modified_data[i+16+p*4+1] = 0x00;
                                modified_data[i+16+p*4+2] = 0x00;
                                modified_data[i+16+p*4+3] = 0x01;
                            }
                            cmsHPROFILE hMod8 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod8) cmsCloseProfile(hMod8);
                        }
                    }
                    
                    break; // Only test first parametric curve found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 3: Create curves programmatically with extreme values
    if (size >= 8) {
        // Extract gamma value from input data
        uint16_t raw_gamma = (data[0] << 8) | data[1];
        cmsFloat64Number gamma = (cmsFloat64Number)raw_gamma / 1000.0; // Scale to reasonable range
        
        // Clamp gamma to avoid mathematical issues
        if (gamma < 0.01) gamma = 0.01;
        if (gamma > 100.0) gamma = 100.0;
        
        // Test gamma curve creation
        cmsToneCurve* gammaCurve = cmsBuildGamma(NULL, gamma);
        if (gammaCurve) {
            // Test evaluation
            cmsUInt16Number result = cmsEvalToneCurve16(gammaCurve, 32767);
            cmsFreeToneCurve(gammaCurve);
        }
        
        // Test tabulated curve with input data
        if (size >= 16) {
            cmsUInt32Number nEntries = (size / 2) % 1024; // Reasonable limit
            if (nEntries > 2) {
                cmsUInt16Number* values = malloc(nEntries * sizeof(cmsUInt16Number));
                if (values) {
                    // Fill with data from input
                    for (cmsUInt32Number j = 0; j < nEntries && j * 2 < size; j++) {
                        values[j] = (data[j*2] << 8) | data[j*2 + 1];
                    }
                    
                    cmsToneCurve* tabCurve = cmsBuildTabulatedToneCurve16(NULL, nEntries, values);
                    if (tabCurve) {
                        // Test evaluation
                        cmsUInt16Number result = cmsEvalToneCurve16(tabCurve, 32767);
                        cmsFreeToneCurve(tabCurve);
                    }
                    
                    free(values);
                }
            }
        }
        
        // Test parametric curves with input-derived parameters
        if (size >= 32) {
            cmsFloat64Number params[10];
            for (int i = 0; i < 10 && i * 2 < size; i++) {
                uint16_t raw = (data[i*2] << 8) | data[i*2 + 1];
                params[i] = (cmsFloat64Number)raw / 32768.0; // Normalize around 1.0
                
                // Ensure parameters are in reasonable ranges
                if (params[i] < 0.01) params[i] = 0.01;
                if (params[i] > 10.0) params[i] = 10.0;
            }
            
            // Test different parametric curve types
            for (cmsInt32Number curveType = 1; curveType <= 8; curveType++) {
                cmsToneCurve* paramCurve = cmsBuildParametricToneCurve(NULL, curveType, params);
                if (paramCurve) {
                    // Test evaluation
                    cmsFloat32Number result = cmsEvalToneCurveFloat(paramCurve, 0.5f);
                    cmsFreeToneCurve(paramCurve);
                }
            }
        }
    }

    return 0;
}