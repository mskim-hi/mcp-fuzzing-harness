#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test Type_LUT8_Read and Type_LUT16_Read for array bounds and allocation vulnerabilities  
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) {
        return 0;
    }

    // Test 1: Basic LUT8 and LUT16 parsing through ICC profiles
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Read tags that commonly contain LUT8/LUT16 data
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        
        for (cmsInt32Number i = 0; i < tagCount && i < 50; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            
            // These tags may contain LUT8 ('mft1') or LUT16 ('mft2') data
            if (sig == cmsSigAToB0Tag || sig == cmsSigAToB1Tag || sig == cmsSigAToB2Tag ||
                sig == cmsSigBToA0Tag || sig == cmsSigBToA1Tag || sig == cmsSigBToA2Tag ||
                sig == cmsSigPreview0Tag || sig == cmsSigPreview1Tag || sig == cmsSigPreview2Tag ||
                sig == cmsSigGamutTag) {
                
                // Reading these triggers Type_LUT8_Read or Type_LUT16_Read
                void* tagData = cmsReadTag(hProfile, sig);
                
                if (tagData) {
                    cmsPipeline* pipeline = (cmsPipeline*)tagData;
                    
                    // Test pipeline properties to validate parsing
                    cmsUInt32Number inputCh = cmsPipelineInputChannels(pipeline);
                    cmsUInt32Number outputCh = cmsPipelineOutputChannels(pipeline);
                    cmsUInt32Number stages = cmsPipelineStageCount(pipeline);
                    
                    // Test pipeline evaluation with reasonable channel counts
                    if (inputCh <= 16 && outputCh <= 16 && inputCh > 0 && outputCh > 0) {
                        cmsFloat32Number input[16] = {0};
                        cmsFloat32Number output[16] = {0};
                        
                        // Use fuzz data to initialize input
                        for (cmsUInt32Number ch = 0; ch < inputCh && ch < 16 && ch * 4 < size; ch++) {
                            uint32_t raw = (data[ch * 4] << 24) | (data[ch * 4 + 1] << 16) |
                                          (data[ch * 4 + 2] << 8) | data[ch * 4 + 3];
                            input[ch] = (cmsFloat32Number)raw / (cmsFloat32Number)0xFFFFFFFF;
                        }
                        
                        cmsPipelineEvalFloat(input, output, pipeline);
                    }
                }
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create synthetic LUT8 and LUT16 data
    if (size >= 1024) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Create basic ICC profile header
            if (size >= 128) {
                // Set profile size
                crafted_data[0] = (size >> 24) & 0xFF;
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                // Set device class and color spaces
                memcpy(crafted_data + 12, "mntr", 4);
                memcpy(crafted_data + 16, "RGB ", 4);
                memcpy(crafted_data + 20, "XYZ ", 4);
                
                // Add tag table with LUT tags
                if (size >= 200) {
                    // Set tag count to 2
                    crafted_data[128] = 0; crafted_data[129] = 0;
                    crafted_data[130] = 0; crafted_data[131] = 2;
                    
                    // Tag 1: A2B0 with LUT8 data
                    memcpy(crafted_data + 132, "A2B0", 4);
                    crafted_data[136] = 0; crafted_data[137] = 0;
                    crafted_data[138] = 0; crafted_data[139] = 200; // Offset
                    crafted_data[140] = 0; crafted_data[141] = 0;
                    crafted_data[142] = 1; crafted_data[143] = 0; // Size 256 bytes
                    
                    // Tag 2: B2A0 with LUT16 data  
                    memcpy(crafted_data + 144, "B2A0", 4);
                    crafted_data[148] = 0; crafted_data[149] = 0;
                    crafted_data[150] = 1; crafted_data[151] = 200; // Offset 456
                    crafted_data[152] = (size - 456) >> 24;
                    crafted_data[153] = (size - 456) >> 16; 
                    crafted_data[154] = (size - 456) >> 8;
                    crafted_data[155] = (size - 456) & 0xFF;
                    
                    // Create LUT8 data at offset 200
                    if (size > 250) {
                        memcpy(crafted_data + 200, "mft1", 4); // LUT8 type signature
                        
                        // LUT8 header
                        crafted_data[208] = 3; // Input channels
                        crafted_data[209] = 3; // Output channels 
                        crafted_data[210] = 8; // CLUT grid points
                        crafted_data[211] = 0; // Reserved
                        
                        // Test with extreme values
                        crafted_data[212] = 0xFF; // Input entries (high byte)
                        crafted_data[213] = 0xFF; // Input entries (low byte) - 65535
                        crafted_data[214] = 0xFF; // Output entries (high byte)
                        crafted_data[215] = 0xFF; // Output entries (low byte) - 65535
                    }
                    
                    // Create LUT16 data at offset 456 
                    if (size > 500) {
                        memcpy(crafted_data + 456, "mft2", 4); // LUT16 type signature
                        
                        // LUT16 header
                        crafted_data[464] = 4; // Input channels - test higher channel count
                        crafted_data[465] = 4; // Output channels
                        crafted_data[466] = 16; // CLUT grid points - larger grid
                        crafted_data[467] = 0; // Reserved
                        
                        // Test with extreme values for LUT16
                        crafted_data[468] = 0x10; // Input entries (high byte)
                        crafted_data[469] = 0x00; // Input entries (low byte) - 4096
                        crafted_data[470] = 0x10; // Output entries (high byte) 
                        crafted_data[471] = 0x00; // Output entries (low byte) - 4096
                    }
                }
            }
            
            // Test the crafted profile
            cmsHPROFILE hCrafted = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hCrafted) {
                void* lut8_tag = cmsReadTag(hCrafted, cmsSigAToB0Tag);
                void* lut16_tag = cmsReadTag(hCrafted, cmsSigBToA0Tag);
                cmsCloseProfile(hCrafted);
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Corrupt LUT headers to test bounds checking
    if (size >= 512) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Look for LUT8 ('mft1') signatures
            for (size_t i = 0; i < size - 16; i++) {
                if (modified_data[i] == 'm' && modified_data[i+1] == 'f' &&
                    modified_data[i+2] == 't' && modified_data[i+3] == '1') {
                    
                    // Found LUT8, test corruptions
                    if (i + 16 < size) {
                        // Test extreme channel counts (bytes 8-9)
                        uint8_t orig_in_ch = modified_data[i+8];
                        uint8_t orig_out_ch = modified_data[i+9];
                        
                        // Test maximum channel counts
                        modified_data[i+8] = 0x0F; // 15 input channels
                        modified_data[i+9] = 0x0F; // 15 output channels
                        cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod1) cmsCloseProfile(hMod1);
                        
                        // Test zero channels
                        modified_data[i+8] = 0x00;
                        modified_data[i+9] = 0x00;
                        cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod2) cmsCloseProfile(hMod2);
                        
                        // Test extreme CLUT grid points (byte 10)
                        modified_data[i+8] = orig_in_ch;
                        modified_data[i+9] = orig_out_ch;
                        modified_data[i+10] = 0xFF; // 255 grid points - huge CLUT
                        cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod3) cmsCloseProfile(hMod3);
                        
                        // Test extreme input/output table sizes (bytes 12-15)
                        memcpy(modified_data, data, size);
                        modified_data[i+12] = 0xFF; // Input entries high
                        modified_data[i+13] = 0xFF; // Input entries low - 65535 entries
                        modified_data[i+14] = 0xFF; // Output entries high
                        modified_data[i+15] = 0xFF; // Output entries low - 65535 entries
                        cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod4) cmsCloseProfile(hMod4);
                    }
                    
                    break; // Only test first LUT8 found
                }
                
                // Look for LUT16 ('mft2') signatures
                if (modified_data[i] == 'm' && modified_data[i+1] == 'f' &&
                    modified_data[i+2] == 't' && modified_data[i+3] == '2') {
                    
                    // Found LUT16, test similar corruptions
                    if (i + 16 < size) {
                        memcpy(modified_data, data, size);
                        
                        // Test extreme channel counts for LUT16
                        modified_data[i+8] = 0x10; // 16 input channels - maximum
                        modified_data[i+9] = 0x10; // 16 output channels - maximum
                        cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod5) cmsCloseProfile(hMod5);
                        
                        // Test huge CLUT grid for LUT16
                        memcpy(modified_data, data, size);
                        modified_data[i+8] = 4;  // 4 channels
                        modified_data[i+9] = 4;
                        modified_data[i+10] = 32; // 32 grid points - very large CLUT
                        cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod6) cmsCloseProfile(hMod6);
                        
                        // Test maximum input/output tables for LUT16
                        memcpy(modified_data, data, size);
                        modified_data[i+12] = 0x40; // Input entries - 16384
                        modified_data[i+13] = 0x00;
                        modified_data[i+14] = 0x40; // Output entries - 16384
                        modified_data[i+15] = 0x00;
                        cmsHPROFILE hMod7 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                        if (hMod7) cmsCloseProfile(hMod7);
                    }
                    
                    break; // Only test first LUT16 found
                }
            }
            
            free(modified_data);
        }
    }

    // Test 4: Create profiles that stress memory allocation in LUT parsing
    if (size >= 64) {
        // Create LUT with calculated sizes to test allocation overflow
        cmsPipeline* testPipeline = cmsPipelineAlloc(NULL, 3, 3);
        if (testPipeline) {
            // Extract grid size from fuzz data
            uint8_t gridSize = data[0] % 32 + 2; // 2-33 grid points
            if (gridSize > 16) gridSize = 16; // Reasonable limit
            
            // Create CLUT stage with fuzzing data
            cmsStage* clutStage = cmsStageAllocCLut16bit(NULL, gridSize, 3, 3, NULL);
            if (clutStage) {
                // Fill CLUT with fuzz data
                cmsUInt16Number* clutTable = cmsStageData(clutStage);
                if (clutTable) {
                    size_t clutEntries = (size_t)gridSize * gridSize * gridSize * 3;
                    for (size_t j = 0; j < clutEntries && j * 2 < size; j++) {
                        clutTable[j] = (data[j * 2] << 8) | data[j * 2 + 1];
                    }
                }
                
                cmsPipelineInsertStage(testPipeline, cmsAT_END, clutStage);
                
                // Test evaluation
                cmsFloat32Number input[3] = {0.5f, 0.5f, 0.5f};
                cmsFloat32Number output[3];
                cmsPipelineEvalFloat(input, output, testPipeline);
            }
            
            cmsPipelineFree(testPipeline);
        }
    }

    return 0;
}