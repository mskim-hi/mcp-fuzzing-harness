#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test Type_UInt8_Read, Type_S15Fixed16_Read and other array parsing functions for vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile parsing that exercises array parsing functions internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading various tag types triggers different array parsing functions
        
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 30; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // This will trigger various array parsing functions depending on tag type
                void* tagData = cmsReadTag(hProfile, sig);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profile with UInt8Array tag (exercises Type_UInt8_Read)
    if (size >= 200) {
        uint8_t *uint8_data = malloc(size);
        if (uint8_data) {
            memcpy(uint8_data, data, size);
            
            // Basic header setup
            uint8_data[0] = (size >> 24) & 0xFF;
            uint8_data[1] = (size >> 16) & 0xFF;
            uint8_data[2] = (size >> 8) & 0xFF;
            uint8_data[3] = size & 0xFF;
            
            memcpy(uint8_data + 12, "mntr", 4);
            memcpy(uint8_data + 16, "RGB ", 4);
            memcpy(uint8_data + 20, "XYZ ", 4);
            
            // One tag - UInt8Array
            uint8_data[128] = 0; uint8_data[129] = 0;
            uint8_data[130] = 0; uint8_data[131] = 1;
            
            // Use a generic tag signature that accepts UInt8Array
            memcpy(uint8_data + 132, "bkpt", 4); // Black point tag
            uint8_data[136] = 0; uint8_data[137] = 0;
            uint8_data[138] = 0; uint8_data[139] = 200; // Offset
            
            uint32_t array_size = size - 200 - 50;
            if (array_size > size) array_size = 100;
            uint8_data[140] = (array_size >> 24) & 0xFF;
            uint8_data[141] = (array_size >> 16) & 0xFF;
            uint8_data[142] = (array_size >> 8) & 0xFF;
            uint8_data[143] = array_size & 0xFF;
            
            // Create UInt8Array data at offset 200
            if (size >= 250) {
                // For this test, we'll create an XYZ tag which can contain array-like data
                memcpy(uint8_data + 200, "XYZ ", 4); // Type signature
                uint8_data[204] = 0; uint8_data[205] = 0;
                uint8_data[206] = 0; uint8_data[207] = 0; // Reserved
                
                // XYZ values using fuzz data (exercises s15Fixed16 parsing)
                for (size_t i = 8; i < array_size && i < size - 200 && 200 + i < size; i++) {
                    uint8_data[200 + i] = data[i % size];
                }
            }
            
            cmsHPROFILE hUInt8 = cmsOpenProfileFromMem(uint8_data, (cmsUInt32Number)size);
            if (hUInt8) {
                void* bkpt = cmsReadTag(hUInt8, cmsSigBlackPointTag);
                cmsCloseProfile(hUInt8);
            }
            
            free(uint8_data);
        }
    }

    // Test 3: Create profile with chromaticity data (exercises Type_Chromaticity_Read)
    if (size >= 300) {
        uint8_t *chroma_data = malloc(size);
        if (chroma_data) {
            memcpy(chroma_data, data, size);
            
            // Basic setup
            chroma_data[0] = (size >> 24) & 0xFF;
            chroma_data[1] = (size >> 16) & 0xFF;
            chroma_data[2] = (size >> 8) & 0xFF;
            chroma_data[3] = size & 0xFF;
            
            memcpy(chroma_data + 12, "mntr", 4);
            memcpy(chroma_data + 16, "RGB ", 4);
            memcpy(chroma_data + 20, "XYZ ", 4);
            
            // Chromaticity tag
            chroma_data[128] = 0; chroma_data[129] = 0;
            chroma_data[130] = 0; chroma_data[131] = 1;
            
            memcpy(chroma_data + 132, "chrm", 4); // Chromaticity tag
            chroma_data[136] = 0; chroma_data[137] = 0;
            chroma_data[138] = 0; chroma_data[139] = 200; // Offset
            chroma_data[140] = 0; chroma_data[141] = 0;
            chroma_data[142] = 0; chroma_data[143] = 100; // Size
            
            // Create chromaticity data at offset 200
            if (size >= 300) {
                memcpy(chroma_data + 200, "chrm", 4); // Type signature
                chroma_data[204] = 0; chroma_data[205] = 0;
                chroma_data[206] = 0; chroma_data[207] = 0; // Reserved
                
                // Number of device channels (uint16, exercises _cmsReadUInt16Number)
                uint16_t channels = (data[0] % 8) + 1; // 1-8 channels
                chroma_data[208] = (channels >> 8) & 0xFF;
                chroma_data[209] = channels & 0xFF;
                
                // Phosphor/Colorant type (uint16)
                uint16_t phosphorType = (data[1] << 8) | data[2];
                chroma_data[210] = (phosphorType >> 8) & 0xFF;
                chroma_data[211] = phosphorType & 0xFF;
                
                // Chromaticity values (x,y pairs for each channel, as s15Fixed16)
                size_t chroma_offset = 212;
                for (uint16_t i = 0; i < channels && chroma_offset + 7 < size; i++) {
                    // x value (s15Fixed16)
                    uint32_t x_val = (data[(i * 8) % size] << 24) | 
                                   (data[(i * 8 + 1) % size] << 16) |
                                   (data[(i * 8 + 2) % size] << 8) | 
                                   data[(i * 8 + 3) % size];
                    
                    chroma_data[chroma_offset + (i * 8)] = (x_val >> 24) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 1] = (x_val >> 16) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 2] = (x_val >> 8) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 3] = x_val & 0xFF;
                    
                    // y value (s15Fixed16)
                    uint32_t y_val = (data[(i * 8 + 4) % size] << 24) | 
                                   (data[(i * 8 + 5) % size] << 16) |
                                   (data[(i * 8 + 6) % size] << 8) | 
                                   data[(i * 8 + 7) % size];
                    
                    chroma_data[chroma_offset + (i * 8) + 4] = (y_val >> 24) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 5] = (y_val >> 16) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 6] = (y_val >> 8) & 0xFF;
                    chroma_data[chroma_offset + (i * 8) + 7] = y_val & 0xFF;
                }
            }
            
            cmsHPROFILE hChroma = cmsOpenProfileFromMem(chroma_data, (cmsUInt32Number)size);
            if (hChroma) {
                void* chrm = cmsReadTag(hChroma, cmsSigChromaticityTag);
                cmsCloseProfile(hChroma);
            }
            
            free(chroma_data);
        }
    }

    // Test 4: Create profile with signature array data
    if (size >= 400) {
        uint8_t *sig_data = malloc(size);
        if (sig_data) {
            memcpy(sig_data, data, size);
            
            // Basic setup
            sig_data[0] = (size >> 24) & 0xFF;
            sig_data[1] = (size >> 16) & 0xFF;
            sig_data[2] = (size >> 8) & 0xFF;
            sig_data[3] = size & 0xFF;
            
            memcpy(sig_data + 12, "mntr", 4);
            memcpy(sig_data + 16, "RGB ", 4);
            memcpy(sig_data + 20, "XYZ ", 4);
            
            // Technology tag (signature)
            sig_data[128] = 0; sig_data[129] = 0;
            sig_data[130] = 0; sig_data[131] = 1;
            
            memcpy(sig_data + 132, "tech", 4); // Technology tag
            sig_data[136] = 0; sig_data[137] = 0;
            sig_data[138] = 0; sig_data[139] = 200; // Offset
            sig_data[140] = 0; sig_data[141] = 0;
            sig_data[142] = 0; sig_data[143] = 12; // Size
            
            // Create signature data at offset 200
            if (size >= 220) {
                memcpy(sig_data + 200, "sig ", 4); // Type signature
                sig_data[204] = 0; sig_data[205] = 0;
                sig_data[206] = 0; sig_data[207] = 0; // Reserved
                
                // Technology signature (4 bytes from fuzz data)
                sig_data[208] = data[0];
                sig_data[209] = data[1]; 
                sig_data[210] = data[2];
                sig_data[211] = data[3];
            }
            
            cmsHPROFILE hSig = cmsOpenProfileFromMem(sig_data, (cmsUInt32Number)size);
            if (hSig) {
                void* tech = cmsReadTag(hSig, cmsSigTechnologyTag);
                cmsCloseProfile(hSig);
            }
            
            free(sig_data);
        }
    }

    // Test 5: Create profile with device settings data (exercises Type_DeviceSettings_Read)
    if (size >= 500) {
        uint8_t *dev_data = malloc(size);
        if (dev_data) {
            memcpy(dev_data, data, size);
            
            // Basic setup
            dev_data[0] = (size >> 24) & 0xFF;
            dev_data[1] = (size >> 16) & 0xFF;
            dev_data[2] = (size >> 8) & 0xFF;
            dev_data[3] = size & 0xFF;
            
            memcpy(dev_data + 12, "prtr", 4); // Printer class
            memcpy(dev_data + 16, "CMYK", 4);
            memcpy(dev_data + 20, "XYZ ", 4);
            
            // Device settings tag - this is a complex structure
            dev_data[128] = 0; dev_data[129] = 0;
            dev_data[130] = 0; dev_data[131] = 1;
            
            memcpy(dev_data + 132, "devs", 4); // Device settings tag
            dev_data[136] = 0; dev_data[137] = 0;
            dev_data[138] = 0; dev_data[139] = 200; // Offset
            
            uint32_t dev_size = size - 200 - 50;
            if (dev_size > size) dev_size = 200;
            dev_data[140] = (dev_size >> 24) & 0xFF;
            dev_data[141] = (dev_size >> 16) & 0xFF;
            dev_data[142] = (dev_size >> 8) & 0xFF;
            dev_data[143] = dev_size & 0xFF;
            
            // Create device settings data at offset 200
            if (size >= 300) {
                // This is a vendor-specific format, use generic structure
                memcpy(dev_data + 200, "devs", 4); // Type signature
                dev_data[204] = 0; dev_data[205] = 0;
                dev_data[206] = 0; dev_data[207] = 0; // Reserved
                
                // Platform signature (4 bytes)
                dev_data[208] = data[4];
                dev_data[209] = data[5];
                dev_data[210] = data[6];
                dev_data[211] = data[7];
                
                // Settings count (uint32, exercises _cmsReadUInt32Number)
                uint32_t settings_count = (data[8] % 50) + 1; // 1-50 settings
                dev_data[212] = (settings_count >> 24) & 0xFF;
                dev_data[213] = (settings_count >> 16) & 0xFF;
                dev_data[214] = (settings_count >> 8) & 0xFF;
                dev_data[215] = settings_count & 0xFF;
                
                // Settings data (array of setting structures)
                size_t settings_offset = 216;
                for (uint32_t i = 0; i < settings_count && settings_offset + 12 < size; i++) {
                    // Setting structure: ID (4 bytes) + value (8 bytes)
                    dev_data[settings_offset + (i * 12)] = data[(i * 12) % size];
                    dev_data[settings_offset + (i * 12) + 1] = data[(i * 12 + 1) % size];
                    dev_data[settings_offset + (i * 12) + 2] = data[(i * 12 + 2) % size];
                    dev_data[settings_offset + (i * 12) + 3] = data[(i * 12 + 3) % size];
                    
                    // 8-byte value (could be various types)
                    for (int j = 4; j < 12; j++) {
                        dev_data[settings_offset + (i * 12) + j] = data[(i * 12 + j) % size];
                    }
                }
            }
            
            cmsHPROFILE hDev = cmsOpenProfileFromMem(dev_data, (cmsUInt32Number)size);
            if (hDev) {
                void* devs = cmsReadTag(hDev, cmsSigDeviceSettingsTag);
                cmsCloseProfile(hDev);
            }
            
            free(dev_data);
        }
    }

    // Test 6: Create profile with video card gamma data (exercises Type_VideoCardGamma_Read)
    if (size >= 600) {
        uint8_t *vcgt_data = malloc(size);
        if (vcgt_data) {
            memcpy(vcgt_data, data, size);
            
            // Basic setup
            vcgt_data[0] = (size >> 24) & 0xFF;
            vcgt_data[1] = (size >> 16) & 0xFF;
            vcgt_data[2] = (size >> 8) & 0xFF;
            vcgt_data[3] = size & 0xFF;
            
            memcpy(vcgt_data + 12, "mntr", 4);
            memcpy(vcgt_data + 16, "RGB ", 4);
            memcpy(vcgt_data + 20, "XYZ ", 4);
            
            // Video card gamma tag
            vcgt_data[128] = 0; vcgt_data[129] = 0;
            vcgt_data[130] = 0; vcgt_data[131] = 1;
            
            memcpy(vcgt_data + 132, "vcgt", 4); // Video card gamma tag
            vcgt_data[136] = 0; vcgt_data[137] = 0;
            vcgt_data[138] = 0; vcgt_data[139] = 200; // Offset
            
            uint32_t vcgt_size = size - 200 - 50;
            if (vcgt_size > size) vcgt_size = 300;
            vcgt_data[140] = (vcgt_size >> 24) & 0xFF;
            vcgt_data[141] = (vcgt_size >> 16) & 0xFF;
            vcgt_data[142] = (vcgt_size >> 8) & 0xFF;
            vcgt_data[143] = vcgt_size & 0xFF;
            
            // Create video card gamma data at offset 200
            if (size >= 500) {
                memcpy(vcgt_data + 200, "vcgt", 4); // Type signature
                vcgt_data[204] = 0; vcgt_data[205] = 0;
                vcgt_data[206] = 0; vcgt_data[207] = 0; // Reserved
                
                // Gamma tag type (uint32)
                uint32_t gamma_type = data[8] % 2; // 0 or 1 
                vcgt_data[208] = (gamma_type >> 24) & 0xFF;
                vcgt_data[209] = (gamma_type >> 16) & 0xFF;
                vcgt_data[210] = (gamma_type >> 8) & 0xFF;
                vcgt_data[211] = gamma_type & 0xFF;
                
                if (gamma_type == 0) {
                    // Table type
                    // Number of channels (uint16)
                    uint16_t channels = 3; // RGB
                    vcgt_data[212] = (channels >> 8) & 0xFF;
                    vcgt_data[213] = channels & 0xFF;
                    
                    // Entries per channel (uint16, exercises _cmsReadUInt16Number)
                    uint16_t entries = (data[9] % 128) + 2; // 2-129 entries
                    vcgt_data[214] = (entries >> 8) & 0xFF;
                    vcgt_data[215] = entries & 0xFF;
                    
                    // Entry size (uint16)
                    uint16_t entry_size = (data[10] % 2) + 1; // 1 or 2 bytes per entry
                    vcgt_data[216] = (entry_size >> 8) & 0xFF;
                    vcgt_data[217] = entry_size & 0xFF;
                    
                    // Gamma table data (array parsing)
                    size_t table_offset = 218;
                    size_t total_entries = channels * entries;
                    
                    for (size_t i = 0; i < total_entries && table_offset < size; i++) {
                        if (entry_size == 1) {
                            // 8-bit entries (exercises Type_UInt8_Read equivalent)
                            vcgt_data[table_offset + i] = data[i % size];
                        } else {
                            // 16-bit entries (exercises _cmsReadUInt16Number)
                            if (table_offset + (i * 2) + 1 < size) {
                                uint16_t entry = (data[(i * 2) % size] << 8) | data[(i * 2 + 1) % size];
                                vcgt_data[table_offset + (i * 2)] = (entry >> 8) & 0xFF;
                                vcgt_data[table_offset + (i * 2) + 1] = entry & 0xFF;
                            }
                        }
                    }
                } else {
                    // Formula type - gamma values as s15Fixed16
                    for (int i = 0; i < 3 && 212 + (i * 12) + 11 < size; i++) { // RGB
                        // Red, Green, Blue gamma (s15Fixed16 each)
                        uint32_t gamma_val = (data[(i * 4) % size] << 24) | 
                                           (data[(i * 4 + 1) % size] << 16) |
                                           (data[(i * 4 + 2) % size] << 8) | 
                                           data[(i * 4 + 3) % size];
                        
                        vcgt_data[212 + (i * 12)] = (gamma_val >> 24) & 0xFF;
                        vcgt_data[212 + (i * 12) + 1] = (gamma_val >> 16) & 0xFF;
                        vcgt_data[212 + (i * 12) + 2] = (gamma_val >> 8) & 0xFF;
                        vcgt_data[212 + (i * 12) + 3] = gamma_val & 0xFF;
                        
                        // Min value (s15Fixed16)
                        uint32_t min_val = (data[(i * 4 + 16) % size] << 24) | 
                                         (data[(i * 4 + 17) % size] << 16) |
                                         (data[(i * 4 + 18) % size] << 8) | 
                                         data[(i * 4 + 19) % size];
                        
                        vcgt_data[212 + (i * 12) + 4] = (min_val >> 24) & 0xFF;
                        vcgt_data[212 + (i * 12) + 5] = (min_val >> 16) & 0xFF;
                        vcgt_data[212 + (i * 12) + 6] = (min_val >> 8) & 0xFF;
                        vcgt_data[212 + (i * 12) + 7] = min_val & 0xFF;
                        
                        // Max value (s15Fixed16)
                        uint32_t max_val = (data[(i * 4 + 32) % size] << 24) | 
                                         (data[(i * 4 + 33) % size] << 16) |
                                         (data[(i * 4 + 34) % size] << 8) | 
                                         data[(i * 4 + 35) % size];
                        
                        vcgt_data[212 + (i * 12) + 8] = (max_val >> 24) & 0xFF;
                        vcgt_data[212 + (i * 12) + 9] = (max_val >> 16) & 0xFF;
                        vcgt_data[212 + (i * 12) + 10] = (max_val >> 8) & 0xFF;
                        vcgt_data[212 + (i * 12) + 11] = max_val & 0xFF;
                    }
                }
            }
            
            cmsHPROFILE hVCGT = cmsOpenProfileFromMem(vcgt_data, (cmsUInt32Number)size);
            if (hVCGT) {
                void* vcgt = cmsReadTag(hVCGT, cmsSigVcgtTag);
                cmsCloseProfile(hVCGT);
            }
            
            free(vcgt_data);
        }
    }

    // Test 7: Test extreme array sizes and overflow conditions
    if (size >= 128) {
        uint8_t *extreme_data = malloc(size);
        if (extreme_data) {
            memcpy(extreme_data, data, size);
            
            // Basic setup
            extreme_data[0] = (size >> 24) & 0xFF;
            extreme_data[1] = (size >> 16) & 0xFF;
            extreme_data[2] = (size >> 8) & 0xFF;
            extreme_data[3] = size & 0xFF;
            
            memcpy(extreme_data + 12, "mntr", 4);
            memcpy(extreme_data + 16, "RGB ", 4);
            memcpy(extreme_data + 20, "XYZ ", 4);
            
            // Tag with extreme array count
            extreme_data[128] = 0; extreme_data[129] = 0;
            extreme_data[130] = 0; extreme_data[131] = 1;
            
            memcpy(extreme_data + 132, "curv", 4); // Curve tag
            extreme_data[136] = 0; extreme_data[137] = 0;
            extreme_data[138] = 0; extreme_data[139] = 200; // Offset
            extreme_data[140] = 0; extreme_data[141] = 0;
            extreme_data[142] = 0; extreme_data[143] = 50; // Size
            
            if (size >= 250) {
                memcpy(extreme_data + 200, "curv", 4);
                extreme_data[204] = 0; extreme_data[205] = 0;
                extreme_data[206] = 0; extreme_data[207] = 0;
                
                // Extreme count that might cause integer overflow when multiplied
                extreme_data[208] = 0xFF; extreme_data[209] = 0xFF;
                extreme_data[210] = 0xFF; extreme_data[211] = 0xFF; // Max uint32
                
                // No actual array data - test count validation
            }
            
            cmsHPROFILE hExtreme = cmsOpenProfileFromMem(extreme_data, (cmsUInt32Number)size);
            if (hExtreme) {
                void* curve = cmsReadTag(hExtreme, cmsSigRedTRCTag);
                cmsCloseProfile(hExtreme);
            }
            
            free(extreme_data);
        }
    }

    return 0;
}