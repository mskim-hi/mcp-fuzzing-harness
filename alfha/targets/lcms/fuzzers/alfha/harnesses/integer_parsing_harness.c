#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test _cmsReadUInt32Number, _cmsReadUInt16Number, _cmsReadXYZNumber for integer parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Profile parsing that exercises integer reading functions internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading various components triggers integer parsing functions
        
        // Reading header fields triggers _cmsReadUInt32Number calls
        cmsFloat64Number version = cmsGetProfileVersion(hProfile);
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hProfile);
        
        // Reading tags triggers various integer reading functions
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // Reading tag data exercises integer parsing extensively
                void* tagData = cmsReadTag(hProfile, sig);
            }
        }
        
        // Use variables to avoid warnings
        (void)version; (void)colorSpace; (void)pcs; (void)deviceClass;
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profiles with extreme integer values in headers
    if (size >= 256) {
        uint8_t *crafted_data = malloc(size);
        if (crafted_data) {
            memcpy(crafted_data, data, size);
            
            // Test 1: Profile with extreme size values
            // Test maximum 32-bit values
            crafted_data[0] = 0xFF; crafted_data[1] = 0xFF;
            crafted_data[2] = 0xFF; crafted_data[3] = 0xFF; // Max uint32
            
            cmsHPROFILE hMaxSize = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
            if (hMaxSize) {
                cmsGetColorSpace(hMaxSize);
                cmsCloseProfile(hMaxSize);
            }
            
            // Test 2: Profile with version field extremes
            memcpy(crafted_data, data, size);
            crafted_data[0] = (size >> 24) & 0xFF; // Valid size
            crafted_data[1] = (size >> 16) & 0xFF;
            crafted_data[2] = (size >> 8) & 0xFF;
            crafted_data[3] = size & 0xFF;
            
            // Version field at offset 8
            if (size > 12) {
                crafted_data[8] = 0xFF;  // Extreme major version
                crafted_data[9] = 0xFF;  // Extreme minor version
                crafted_data[10] = 0xFF; // Extreme sub version
                crafted_data[11] = 0xFF; // Reserved
                
                cmsHPROFILE hMaxVer = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                if (hMaxVer) {
                    cmsFloat64Number ver = cmsGetProfileVersion(hMaxVer);
                    cmsCloseProfile(hMaxVer);
                }
            }
            
            // Test 3: Profile with extreme creation date/time values  
            if (size > 64) {
                memcpy(crafted_data, data, size);
                crafted_data[0] = (size >> 24) & 0xFF; // Valid size
                crafted_data[1] = (size >> 16) & 0xFF;
                crafted_data[2] = (size >> 8) & 0xFF;
                crafted_data[3] = size & 0xFF;
                
                // Date/time at offset 24 (12 bytes: year, month, day, hour, min, sec as uint16 each)
                for (int i = 24; i < 36 && i < size; i++) {
                    crafted_data[i] = 0xFF; // Max uint16 values
                }
                
                cmsHPROFILE hMaxDate = cmsOpenProfileFromMem(crafted_data, (cmsUInt32Number)size);
                if (hMaxDate) {
                    cmsGetColorSpace(hMaxDate);
                    cmsCloseProfile(hMaxDate);
                }
            }
            
            free(crafted_data);
        }
    }

    // Test 3: Create profiles with extreme tag offset and size values
    if (size >= 512) {
        uint8_t *tag_data = malloc(size);
        if (tag_data) {
            memcpy(tag_data, data, size);
            
            // Set up basic profile header
            tag_data[0] = (size >> 24) & 0xFF;
            tag_data[1] = (size >> 16) & 0xFF;
            tag_data[2] = (size >> 8) & 0xFF;
            tag_data[3] = size & 0xFF;
            
            memcpy(tag_data + 12, "mntr", 4);
            memcpy(tag_data + 16, "RGB ", 4);
            memcpy(tag_data + 20, "XYZ ", 4);
            
            // Set tag count
            tag_data[128] = 0; tag_data[129] = 0;
            tag_data[130] = 0; tag_data[131] = 3; // 3 tags
            
            // Test 1: Tag with maximum offset value
            memcpy(tag_data + 132, "wtpt", 4);
            tag_data[136] = 0xFF; tag_data[137] = 0xFF;
            tag_data[138] = 0xFF; tag_data[139] = 0xFF; // Max uint32 offset
            tag_data[140] = 0; tag_data[141] = 0;
            tag_data[142] = 0; tag_data[143] = 20; // Small size
            
            // Test 2: Tag with maximum size value
            memcpy(tag_data + 144, "cprt", 4);
            tag_data[148] = 0; tag_data[149] = 0;
            tag_data[150] = 0; tag_data[151] = 200; // Valid offset
            tag_data[152] = 0xFF; tag_data[153] = 0xFF;
            tag_data[154] = 0xFF; tag_data[155] = 0xFF; // Max uint32 size
            
            // Test 3: Tag with zero values
            memcpy(tag_data + 156, "desc", 4);
            tag_data[160] = 0; tag_data[161] = 0;
            tag_data[162] = 0; tag_data[163] = 0; // Zero offset
            tag_data[164] = 0; tag_data[165] = 0;
            tag_data[166] = 0; tag_data[167] = 0; // Zero size
            
            cmsHPROFILE hTagExtreme = cmsOpenProfileFromMem(tag_data, (cmsUInt32Number)size);
            if (hTagExtreme) {
                // Try to read the problematic tags
                void* wtpt = cmsReadTag(hTagExtreme, cmsSigWhitePointTag);
                void* cprt = cmsReadTag(hTagExtreme, cmsSigCopyrightTag);
                void* desc = cmsReadTag(hTagExtreme, cmsSigProfileDescriptionTag);
                cmsCloseProfile(hTagExtreme);
            }
            
            free(tag_data);
        }
    }

    // Test 4: Test XYZ number parsing with extreme values
    if (size >= 400) {
        uint8_t *xyz_data = malloc(size);
        if (xyz_data) {
            memcpy(xyz_data, data, size);
            
            // Set up basic profile
            xyz_data[0] = (size >> 24) & 0xFF;
            xyz_data[1] = (size >> 16) & 0xFF;
            xyz_data[2] = (size >> 8) & 0xFF;
            xyz_data[3] = size & 0xFF;
            
            memcpy(xyz_data + 12, "mntr", 4);
            memcpy(xyz_data + 16, "RGB ", 4);
            memcpy(xyz_data + 20, "XYZ ", 4);
            
            // One XYZ tag
            xyz_data[128] = 0; xyz_data[129] = 0;
            xyz_data[130] = 0; xyz_data[131] = 1;
            
            memcpy(xyz_data + 132, "wtpt", 4);
            xyz_data[136] = 0; xyz_data[137] = 0;
            xyz_data[138] = 0; xyz_data[139] = 200; // Offset
            xyz_data[140] = 0; xyz_data[141] = 0;
            xyz_data[142] = 0; xyz_data[143] = 20; // Size
            
            // Create XYZ data with extreme values at offset 200
            if (size >= 220) {
                memcpy(xyz_data + 200, "XYZ ", 4); // Type signature
                xyz_data[204] = 0; xyz_data[205] = 0;
                xyz_data[206] = 0; xyz_data[207] = 0; // Reserved
                
                // XYZ values (12 bytes total, 4 bytes each for X, Y, Z as s15Fixed16)
                // Test extreme s15Fixed16 values
                
                // Max positive s15Fixed16 (0x7FFFFFFF)
                xyz_data[208] = 0x7F; xyz_data[209] = 0xFF;
                xyz_data[210] = 0xFF; xyz_data[211] = 0xFF;
                
                // Max negative s15Fixed16 (0x80000000)  
                xyz_data[212] = 0x80; xyz_data[213] = 0x00;
                xyz_data[214] = 0x00; xyz_data[215] = 0x00;
                
                // Fuzzed s15Fixed16 value
                if (size >= 224) {
                    xyz_data[216] = data[0]; xyz_data[217] = data[1];
                    xyz_data[218] = data[2]; xyz_data[219] = data[3];
                }
            }
            
            cmsHPROFILE hXYZ = cmsOpenProfileFromMem(xyz_data, (cmsUInt32Number)size);
            if (hXYZ) {
                void* wtpt = cmsReadTag(hXYZ, cmsSigWhitePointTag);
                cmsCloseProfile(hXYZ);
            }
            
            free(xyz_data);
        }
    }

    // Test 5: Test curve data that exercises 16-bit integer parsing
    if (size >= 300) {
        uint8_t *curve_data = malloc(size);
        if (curve_data) {
            memcpy(curve_data, data, size);
            
            // Basic setup
            curve_data[0] = (size >> 24) & 0xFF;
            curve_data[1] = (size >> 16) & 0xFF;
            curve_data[2] = (size >> 8) & 0xFF;
            curve_data[3] = size & 0xFF;
            
            memcpy(curve_data + 12, "mntr", 4);
            memcpy(curve_data + 16, "RGB ", 4);
            memcpy(curve_data + 20, "XYZ ", 4);
            
            // One curve tag
            curve_data[128] = 0; curve_data[129] = 0;
            curve_data[130] = 0; curve_data[131] = 1;
            
            memcpy(curve_data + 132, "rTRC", 4); // Red tone curve
            curve_data[136] = 0; curve_data[137] = 0;
            curve_data[138] = 0; curve_data[139] = 200; // Offset
            
            uint32_t curve_size = size - 200 - 50;
            if (curve_size > size) curve_size = 50;
            curve_data[140] = (curve_size >> 24) & 0xFF;
            curve_data[141] = (curve_size >> 16) & 0xFF;
            curve_data[142] = (curve_size >> 8) & 0xFF;
            curve_data[143] = curve_size & 0xFF;
            
            // Create curve data at offset 200
            if (size >= 250) {
                memcpy(curve_data + 200, "curv", 4); // Type signature
                curve_data[204] = 0; curve_data[205] = 0;
                curve_data[206] = 0; curve_data[207] = 0; // Reserved
                
                // Count of entries (exercises _cmsReadUInt32Number)
                uint32_t curveCount = (data[4] % 100) + 2; // 2-101 entries
                curve_data[208] = (curveCount >> 24) & 0xFF;
                curve_data[209] = (curveCount >> 16) & 0xFF;
                curve_data[210] = (curveCount >> 8) & 0xFF;
                curve_data[211] = curveCount & 0xFF;
                
                // Curve entries (each uint16, exercises _cmsReadUInt16Number)
                size_t entry_start = 212;
                for (uint32_t i = 0; i < curveCount && entry_start + 1 < size; i++) {
                    // Use extreme 16-bit values
                    uint16_t entry;
                    if (i % 4 == 0) {
                        entry = 0x0000; // Min
                    } else if (i % 4 == 1) {
                        entry = 0xFFFF; // Max
                    } else if (i % 4 == 2) {
                        entry = 0x8000; // Mid
                    } else {
                        entry = (data[i % size] << 8) | data[(i + 1) % size]; // Fuzzed
                    }
                    
                    curve_data[entry_start + (i * 2)] = (entry >> 8) & 0xFF;
                    curve_data[entry_start + (i * 2) + 1] = entry & 0xFF;
                }
            }
            
            cmsHPROFILE hCurve = cmsOpenProfileFromMem(curve_data, (cmsUInt32Number)size);
            if (hCurve) {
                void* curve = cmsReadTag(hCurve, cmsSigRedTRCTag);
                cmsCloseProfile(hCurve);
            }
            
            free(curve_data);
        }
    }

    // Test 6: Test LUT data that heavily exercises integer parsing
    if (size >= 600) {
        uint8_t *lut_data = malloc(size);
        if (lut_data) {
            memcpy(lut_data, data, size);
            
            // Basic setup
            lut_data[0] = (size >> 24) & 0xFF;
            lut_data[1] = (size >> 16) & 0xFF;
            lut_data[2] = (size >> 8) & 0xFF;
            lut_data[3] = size & 0xFF;
            
            memcpy(lut_data + 12, "mntr", 4);
            memcpy(lut_data + 16, "RGB ", 4);
            memcpy(lut_data + 20, "XYZ ", 4);
            
            // LUT tag
            lut_data[128] = 0; lut_data[129] = 0;
            lut_data[130] = 0; lut_data[131] = 1;
            
            memcpy(lut_data + 132, "A2B0", 4);
            lut_data[136] = 0; lut_data[137] = 0;
            lut_data[138] = 0; lut_data[139] = 200; // Offset
            
            uint32_t lut_size = size - 200 - 50;
            if (lut_size > size) lut_size = 200;
            lut_data[140] = (lut_size >> 24) & 0xFF;
            lut_data[141] = (lut_size >> 16) & 0xFF;
            lut_data[142] = (lut_size >> 8) & 0xFF;
            lut_data[143] = lut_size & 0xFF;
            
            // Create LUT8 data at offset 200
            if (size >= 400) {
                memcpy(lut_data + 200, "mft1", 4); // LUT8 type
                lut_data[204] = 0; lut_data[205] = 0;
                lut_data[206] = 0; lut_data[207] = 0; // Reserved
                
                // LUT8 header (exercises multiple integer reads)
                lut_data[208] = 3; // Input channels
                lut_data[209] = 3; // Output channels  
                lut_data[210] = 8; // CLUT grid points
                lut_data[211] = 0; // Reserved
                
                // Matrix (9 x s15Fixed16 values, exercises _cmsReadXYZNumber equivalent)
                for (int i = 0; i < 36 && 212 + i < size; i++) {
                    lut_data[212 + i] = data[i % size];
                }
                
                // Input table size (uint16 each, exercises _cmsReadUInt16Number)
                lut_data[248] = 0; lut_data[249] = 255; // Input tables: 256 entries each
                lut_data[250] = 0; lut_data[251] = 255;
                lut_data[252] = 0; lut_data[253] = 255;
                
                // Output table size (uint16 each)
                lut_data[254] = 0; lut_data[255] = 255; // Output tables: 256 entries each
                lut_data[256] = 0; lut_data[257] = 255;
                lut_data[258] = 0; lut_data[259] = 255;
                
                // Fill remaining space with fuzzed LUT data
                for (size_t i = 260; i < size && i < 400; i++) {
                    lut_data[i] = data[i % size];
                }
            }
            
            cmsHPROFILE hLUT = cmsOpenProfileFromMem(lut_data, (cmsUInt32Number)size);
            if (hLUT) {
                void* lut = cmsReadTag(hLUT, cmsSigAToB0Tag);
                cmsCloseProfile(hLUT);
            }
            
            free(lut_data);
        }
    }

    // Test 7: Test integer overflow scenarios in tag parsing
    if (size >= 100) {
        uint8_t *overflow_data = malloc(size);
        if (overflow_data) {
            memcpy(overflow_data, data, size);
            
            // Basic setup
            overflow_data[0] = (size >> 24) & 0xFF;
            overflow_data[1] = (size >> 16) & 0xFF;
            overflow_data[2] = (size >> 8) & 0xFF;
            overflow_data[3] = size & 0xFF;
            
            memcpy(overflow_data + 12, "mntr", 4);
            memcpy(overflow_data + 16, "RGB ", 4);
            memcpy(overflow_data + 20, "XYZ ", 4);
            
            // Tag with size that could cause integer overflow when used in calculations
            overflow_data[128] = 0; overflow_data[129] = 0;
            overflow_data[130] = 0; overflow_data[131] = 1;
            
            memcpy(overflow_data + 132, "desc", 4);
            overflow_data[136] = 0; overflow_data[137] = 0;
            overflow_data[138] = 0; overflow_data[139] = 200; // Offset
            
            // Large size that might cause overflow when multiplied
            overflow_data[140] = 0x7F; overflow_data[141] = 0xFF;
            overflow_data[142] = 0xFF; overflow_data[143] = 0xFF; // Near max int32
            
            cmsHPROFILE hOverflow = cmsOpenProfileFromMem(overflow_data, (cmsUInt32Number)size);
            if (hOverflow) {
                void* desc = cmsReadTag(hOverflow, cmsSigProfileDescriptionTag);
                cmsCloseProfile(hOverflow);
            }
            
            free(overflow_data);
        }
    }

    return 0;
}