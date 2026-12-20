#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_LUTA2B_Read and Type_LUTB2A_Read for complex LUT parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger LUT parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read all LUTs which triggers Type_LUTA2B_Read and Type_LUTB2A_Read
        cmsPipeline* pipeline;
        
        // Test Input LUTs for all rendering intents
        pipeline = _cmsReadInputLUT(hProfile, INTENT_PERCEPTUAL);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadInputLUT(hProfile, INTENT_RELATIVE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadInputLUT(hProfile, INTENT_SATURATION);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadInputLUT(hProfile, INTENT_ABSOLUTE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        // Test Output LUTs for all rendering intents  
        pipeline = _cmsReadOutputLUT(hProfile, INTENT_PERCEPTUAL);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadOutputLUT(hProfile, INTENT_RELATIVE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadOutputLUT(hProfile, INTENT_SATURATION);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadOutputLUT(hProfile, INTENT_ABSOLUTE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        // Test Device Link LUTs
        pipeline = _cmsReadDevicelinkLUT(hProfile, INTENT_PERCEPTUAL);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadDevicelinkLUT(hProfile, INTENT_RELATIVE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadDevicelinkLUT(hProfile, INTENT_SATURATION);
        if (pipeline) cmsPipelineFree(pipeline);
        
        pipeline = _cmsReadDevicelinkLUT(hProfile, INTENT_ABSOLUTE_COLORIMETRIC);
        if (pipeline) cmsPipelineFree(pipeline);
        
        // Test reading all tags which may contain LUTs
        cmsInt32Number i, n;
        cmsTagSignature sig;
        
        n = cmsGetTagCount(hProfile);
        for (i = 0; i < n && i < 100; i++) { // Limit to prevent excessive processing
            sig = cmsGetTagSignature(hProfile, i);
            
            // These tags commonly contain LUTs
            if (sig == cmsSigAToB0Tag || sig == cmsSigAToB1Tag || sig == cmsSigAToB2Tag ||
                sig == cmsSigBToA0Tag || sig == cmsSigBToA1Tag || sig == cmsSigBToA2Tag ||
                sig == cmsSigPreview0Tag || sig == cmsSigPreview1Tag || sig == cmsSigPreview2Tag ||
                sig == cmsSigDToB0Tag || sig == cmsSigDToB1Tag || sig == cmsSigDToB2Tag ||
                sig == cmsSigDToB3Tag || sig == cmsSigBToD0Tag || sig == cmsSigBToD1Tag ||
                sig == cmsSigBToD2Tag || sig == cmsSigBToD3Tag) {
                
                void* tagData = cmsReadTag(hProfile, sig);
                // tagData will be processed by Type_LUTA2B_Read or Type_LUTB2A_Read
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic LUT data to test edge cases
    if (size >= 1024) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Find and corrupt LUT tag signatures if they exist
            for (size_t i = 0; i < size - 4; i++) {
                // Look for 'mAB ' (LUTA2B) or 'mBA ' (LUTB2A) signatures
                if (i + 12 < size && 
                    ((modified_data[i] == 'm' && modified_data[i+1] == 'A' && 
                      modified_data[i+2] == 'B' && modified_data[i+3] == ' ') ||
                     (modified_data[i] == 'm' && modified_data[i+1] == 'B' && 
                      modified_data[i+2] == 'A' && modified_data[i+3] == ' '))) {
                    
                    // Test with corrupted input/output channels (bytes 8-9)
                    uint8_t original_in = modified_data[i+8];
                    uint8_t original_out = modified_data[i+9];
                    
                    // Test extreme channel counts
                    modified_data[i+8] = 0xFF; // 255 input channels
                    modified_data[i+9] = 0xFF; // 255 output channels
                    cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                    if (hMod1) cmsCloseProfile(hMod1);
                    
                    // Test zero channels
                    modified_data[i+8] = 0x00;
                    modified_data[i+9] = 0x00;
                    cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                    if (hMod2) cmsCloseProfile(hMod2);
                    
                    // Restore original values
                    modified_data[i+8] = original_in;
                    modified_data[i+9] = original_out;
                    
                    // Test corrupted offset values (bytes 12-27)
                    if (i + 28 < size) {
                        // Corrupt B-curve offset
                        modified_data[i+12] = 0xFF;
                        modified_data[i+13] = 0xFF;
                        modified_data[i+14] = 0xFF;
                        modified_data[i+15] = 0xFF;
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Restore and test matrix offset corruption
                        memcpy(modified_data, data, size);
                        modified_data[i+16] = 0xFF;
                        modified_data[i+17] = 0xFF;
                        modified_data[i+18] = 0xFF;
                        modified_data[i+19] = 0xFF;
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                        
                        // Test M-curve offset corruption
                        memcpy(modified_data, data, size);
                        modified_data[i+20] = 0xFF;
                        modified_data[i+21] = 0xFF;
                        modified_data[i+22] = 0xFF;
                        modified_data[i+23] = 0xFF;
                        cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod5) cmsCloseProfile(hMod5);
                        
                        // Test CLUT offset corruption
                        memcpy(modified_data, data, size);
                        modified_data[i+24] = 0xFF;
                        modified_data[i+25] = 0xFF;
                        modified_data[i+26] = 0xFF;
                        modified_data[i+27] = 0xFF;
                        cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod6) cmsCloseProfile(hMod6);
                        
                        // Test A-curve offset corruption
                        memcpy(modified_data, data, size);
                        modified_data[i+28] = 0xFF;
                        modified_data[i+29] = 0xFF;
                        modified_data[i+30] = 0xFF;
                        modified_data[i+31] = 0xFF;
                        cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod7) cmsCloseProfile(hMod7);
                    }
                    
                    break; // Only test first LUT found
                }
            }
            
            free(modified_data);
        }
    }

    return 0;
}