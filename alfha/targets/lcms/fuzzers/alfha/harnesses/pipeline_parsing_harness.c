#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_Pipeline_Read for complex multi-element pipeline parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Test 1: Basic profile opening to trigger pipeline parsing
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain pipelines (mpe type)
        cmsInt32Number i, n;
        cmsTagSignature sig;
        
        n = cmsGetTagCount(hProfile);
        for (i = 0; i < n && i < 50; i++) { // Limit iterations
            sig = cmsGetTagSignature(hProfile, i);
            
            // These tags may contain pipeline data (multiProcessElement type)
            if (sig == cmsSigDToB0Tag || sig == cmsSigDToB1Tag || sig == cmsSigDToB2Tag ||
                sig == cmsSigDToB3Tag || sig == cmsSigBToD0Tag || sig == cmsSigBToD1Tag ||
                sig == cmsSigBToD2Tag || sig == cmsSigBToD3Tag ||
                sig == cmsSigAToB0Tag || sig == cmsSigAToB1Tag || sig == cmsSigAToB2Tag ||
                sig == cmsSigBToA0Tag || sig == cmsSigBToA1Tag || sig == cmsSigBToA2Tag ||
                sig == cmsSigPreview0Tag || sig == cmsSigPreview1Tag || sig == cmsSigPreview2Tag ||
                sig == cmsSigGamutTag) {
                
                // Reading these tags triggers Type_Pipeline_Read if they contain 'mpe ' data
                void* tagData = cmsReadTag(hProfile, sig);
                
                // If it's a pipeline, try to use it
                if (tagData) {
                    cmsPipeline* pipeline = (cmsPipeline*)tagData;
                    
                    // Test pipeline properties
                    cmsUInt32Number inputChannels = cmsPipelineInputChannels(pipeline);
                    cmsUInt32Number outputChannels = cmsPipelineOutputChannels(pipeline);
                    cmsUInt32Number stageCount = cmsPipelineStageCount(pipeline);
                    
                    // Test pipeline evaluation if reasonable channel counts
                    if (inputChannels <= 16 && outputChannels <= 16 && inputChannels > 0 && outputChannels > 0) {
                        cmsFloat32Number input[16] = {0};
                        cmsFloat32Number output[16] = {0};
                        
                        // Initialize input with some test values
                        for (cmsUInt32Number ch = 0; ch < inputChannels && ch < 16; ch++) {
                            input[ch] = 0.5f;
                        }
                        
                        // Evaluate pipeline
                        cmsPipelineEvalFloat(input, output, pipeline);
                    }
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic pipeline data to test edge cases
    if (size >= 512) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for 'mpe ' signatures (multiProcessElement)
            for (size_t i = 0; i < size - 8; i++) {
                if (modified_data[i] == 'm' && modified_data[i+1] == 'p' &&
                    modified_data[i+2] == 'e' && modified_data[i+3] == ' ') {
                    
                    // Found an mpe signature, test corruptions
                    
                    // Test 1: Corrupt input/output channel counts (bytes 8-9)
                    if (i + 12 < size) {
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
                        
                        // Test mismatched channels
                        modified_data[i+8] = 0x01;
                        modified_data[i+9] = 0x10;
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Restore original values
                        modified_data[i+8] = original_in;
                        modified_data[i+9] = original_out;
                    }
                    
                    // Test 2: Corrupt number of processing elements (bytes 12-15)
                    if (i + 16 < size) {
                        memcpy(modified_data, data, size);
                        
                        // Test large number of elements
                        modified_data[i+12] = 0x00;
                        modified_data[i+13] = 0x00;
                        modified_data[i+14] = 0x01;
                        modified_data[i+15] = 0x00; // 256 elements
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                        
                        // Test zero elements
                        modified_data[i+12] = 0x00;
                        modified_data[i+13] = 0x00;
                        modified_data[i+14] = 0x00;
                        modified_data[i+15] = 0x00;
                        cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod5) cmsCloseProfile(hMod5);
                    }
                    
                    break; // Only test first pipeline found
                }
            }
            
            // Look for and corrupt individual processing element signatures
            for (size_t i = 0; i < size - 12; i++) {
                // Look for common processing element signatures
                if ((modified_data[i] == 'c' && modified_data[i+1] == 'v' &&
                     modified_data[i+2] == 's' && modified_data[i+3] == 't') || // cvst (curve set)
                    (modified_data[i] == 'm' && modified_data[i+1] == 'a' &&
                     modified_data[i+2] == 't' && modified_data[i+3] == 'f') || // matf (matrix)
                    (modified_data[i] == 'c' && modified_data[i+1] == 'l' &&
                     modified_data[i+2] == 'u' && modified_data[i+3] == 't')) { // clut
                    
                    // Test corrupting element size (bytes 8-11)
                    if (i + 12 <= size) {
                        memcpy(modified_data, data, size);
                        
                        // Set extremely large element size
                        modified_data[i+8] = 0xFF;
                        modified_data[i+9] = 0xFF;
                        modified_data[i+10] = 0xFF;
                        modified_data[i+11] = 0xFF;
                        cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod6) cmsCloseProfile(hMod6);
                        
                        // Set zero element size
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        modified_data[i+10] = 0x00;
                        modified_data[i+11] = 0x00;
                        cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod7) cmsCloseProfile(hMod7);
                        
                        // Test specific element corruptions
                        memcpy(modified_data, data, size);
                        
                        // For curve set elements, corrupt input/output channels (bytes 12-15)
                        if (modified_data[i] == 'c' && modified_data[i+1] == 'v' &&
                            modified_data[i+2] == 's' && modified_data[i+3] == 't' && i + 16 <= size) {
                            
                            modified_data[i+12] = 0xFF; // 65535 input channels
                            modified_data[i+13] = 0xFF;
                            modified_data[i+14] = 0xFF; // 65535 output channels  
                            modified_data[i+15] = 0xFF;
                            cmsHPROFILE hMod8 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod8) cmsCloseProfile(hMod8);
                        }
                        
                        // For CLUT elements, corrupt grid points (byte 12)
                        if (modified_data[i] == 'c' && modified_data[i+1] == 'l' &&
                            modified_data[i+2] == 'u' && modified_data[i+3] == 't' && i + 20 <= size) {
                            
                            memcpy(modified_data, data, size);
                            
                            // Set all grid points to maximum
                            for (int j = 0; j < 16; j++) {
                                modified_data[i+12+j] = 0xFF;
                            }
                            cmsHPROFILE hMod9 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                            if (hMod9) cmsCloseProfile(hMod9);
                        }
                    }
                    
                    break; // Only test first element found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 3: Create pipeline programmatically and stress test
    cmsPipeline* testPipeline = cmsPipelineAlloc(NULL, 3, 3); // RGB to RGB
    if (testPipeline) {
        // Use input data to create curve parameters
        if (size >= 16) {
            cmsFloat64Number params[10];
            
            // Extract parameters from input data
            for (int i = 0; i < 10 && i * 2 < size; i++) {
                uint16_t raw = (data[i*2] << 8) | data[i*2 + 1];
                params[i] = (cmsFloat64Number)raw / 65535.0; // Normalize to 0-1
                
                // Clamp to reasonable range to avoid mathematical errors
                if (params[i] < 0.001) params[i] = 0.001;
                if (params[i] > 100.0) params[i] = 100.0;
            }
            
            // Create various stages with the extracted parameters
            cmsToneCurve* curves[3];
            for (int i = 0; i < 3; i++) {
                curves[i] = cmsBuildParametricToneCurve(NULL, 1, &params[i]); // Gamma curve
            }
            
            if (curves[0] && curves[1] && curves[2]) {
                cmsStage* curveStage = cmsStageAllocToneCurves(NULL, 3, curves);
                if (curveStage) {
                    cmsPipelineInsertStage(testPipeline, cmsAT_END, curveStage);
                    
                    // Test pipeline evaluation
                    cmsFloat32Number input[3] = {0.5f, 0.5f, 0.5f};
                    cmsFloat32Number output[3];
                    cmsPipelineEvalFloat(input, output, testPipeline);
                }
                
                cmsFreeToneCurveTriple(curves);
            }
        }
        
        cmsPipelineFree(testPipeline);
    }

    return 0;
}