#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "lcms2.h"

// Test ReadPositionTable and position table parsing for offset validation vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic profile parsing that exercises ReadPositionTable internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Reading various tag types with position tables triggers ReadPositionTable
        
        cmsInt32Number tagCount = cmsGetTagCount(hProfile);
        for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != 0) {
                // Reading complex tags with position tables
                void* tagData = cmsReadTag(hProfile, sig);
            }
        }
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Create profile with LUT that has position table
    if (size >= 512) {
        uint8_t *lut_data = malloc(size);
        if (lut_data) {
            memcpy(lut_data, data, size);
            
            // Basic header setup
            lut_data[0] = (size >> 24) & 0xFF;
            lut_data[1] = (size >> 16) & 0xFF;
            lut_data[2] = (size >> 8) & 0xFF;
            lut_data[3] = size & 0xFF;
            
            memcpy(lut_data + 12, "mntr", 4);
            memcpy(lut_data + 16, "RGB ", 4);
            memcpy(lut_data + 20, "XYZ ", 4);
            
            // LUTA2B tag (has position table for curves and CLUT)
            lut_data[128] = 0; lut_data[129] = 0;
            lut_data[130] = 0; lut_data[131] = 1;
            
            memcpy(lut_data + 132, "A2B0", 4);
            lut_data[136] = 0; lut_data[137] = 0;
            lut_data[138] = 0; lut_data[139] = 200; // Offset
            
            uint32_t lut_size = size - 200 - 50;
            if (lut_size > size) lut_size = 300;
            lut_data[140] = (lut_size >> 24) & 0xFF;
            lut_data[141] = (lut_size >> 16) & 0xFF;
            lut_data[142] = (lut_size >> 8) & 0xFF;
            lut_data[143] = lut_size & 0xFF;
            
            // Create LUTA2B data at offset 200 (has position table)
            if (size >= 500) {
                memcpy(lut_data + 200, "mft2", 4); // LUTA2B type
                lut_data[204] = 0; lut_data[205] = 0;
                lut_data[206] = 0; lut_data[207] = 0; // Reserved
                
                // Input channels
                lut_data[208] = 3; // RGB input
                
                // Output channels  
                lut_data[209] = 3; // RGB output
                
                // Reserved
                lut_data[210] = 0; lut_data[211] = 0;
                
                // Offset to B curves (exercises ReadPositionTable)
                uint32_t b_curve_offset = 300;
                lut_data[212] = (b_curve_offset >> 24) & 0xFF;
                lut_data[213] = (b_curve_offset >> 16) & 0xFF;
                lut_data[214] = (b_curve_offset >> 8) & 0xFF;
                lut_data[215] = b_curve_offset & 0xFF;
                
                // Offset to matrix
                uint32_t matrix_offset = 0; // No matrix
                lut_data[216] = (matrix_offset >> 24) & 0xFF;
                lut_data[217] = (matrix_offset >> 16) & 0xFF;
                lut_data[218] = (matrix_offset >> 8) & 0xFF;
                lut_data[219] = matrix_offset & 0xFF;
                
                // Offset to M curves
                uint32_t m_curve_offset = 400;
                lut_data[220] = (m_curve_offset >> 24) & 0xFF;
                lut_data[221] = (m_curve_offset >> 16) & 0xFF;
                lut_data[222] = (m_curve_offset >> 8) & 0xFF;
                lut_data[223] = m_curve_offset & 0xFF;
                
                // Offset to CLUT
                uint32_t clut_offset = 500; 
                lut_data[224] = (clut_offset >> 24) & 0xFF;
                lut_data[225] = (clut_offset >> 16) & 0xFF;
                lut_data[226] = (clut_offset >> 8) & 0xFF;
                lut_data[227] = clut_offset & 0xFF;
                
                // Offset to A curves
                uint32_t a_curve_offset = 600;
                lut_data[228] = (a_curve_offset >> 24) & 0xFF;
                lut_data[229] = (a_curve_offset >> 16) & 0xFF;
                lut_data[230] = (a_curve_offset >> 8) & 0xFF;
                lut_data[231] = a_curve_offset & 0xFF;
                
                // Put curve data at calculated offsets (if space allows)
                // This exercises ReadPositionTable when parsing
                
                // B curves at offset 300
                if (b_curve_offset + 20 < size) {
                    memcpy(lut_data + b_curve_offset, "curv", 4);
                    lut_data[b_curve_offset + 4] = 0; lut_data[b_curve_offset + 5] = 0;
                    lut_data[b_curve_offset + 6] = 0; lut_data[b_curve_offset + 7] = 0;
                    lut_data[b_curve_offset + 8] = 0; lut_data[b_curve_offset + 9] = 0;
                    lut_data[b_curve_offset + 10] = 0; lut_data[b_curve_offset + 11] = 2; // 2 entries
                    lut_data[b_curve_offset + 12] = 0; lut_data[b_curve_offset + 13] = 0;   // Entry 1
                    lut_data[b_curve_offset + 14] = 0xFF; lut_data[b_curve_offset + 15] = 0xFF; // Entry 2
                }
                
                // M curves at offset 400 
                if (m_curve_offset + 20 < size) {
                    memcpy(lut_data + m_curve_offset, "curv", 4);
                    lut_data[m_curve_offset + 4] = 0; lut_data[m_curve_offset + 5] = 0;
                    lut_data[m_curve_offset + 6] = 0; lut_data[m_curve_offset + 7] = 0;
                    lut_data[m_curve_offset + 8] = 0; lut_data[m_curve_offset + 9] = 0;
                    lut_data[m_curve_offset + 10] = 0; lut_data[m_curve_offset + 11] = 1; // Identity
                }
                
                // A curves at offset 600
                if (a_curve_offset + 20 < size) {
                    memcpy(lut_data + a_curve_offset, "curv", 4);
                    lut_data[a_curve_offset + 4] = 0; lut_data[a_curve_offset + 5] = 0;
                    lut_data[a_curve_offset + 6] = 0; lut_data[a_curve_offset + 7] = 0;
                    lut_data[a_curve_offset + 8] = 0; lut_data[a_curve_offset + 9] = 0;
                    lut_data[a_curve_offset + 10] = 0; lut_data[a_curve_offset + 11] = 1; // Identity
                }
                
                // CLUT data at offset 500
                if (clut_offset + 50 < size) {
                    // CLUT grid points
                    for (int i = 0; i < 16; i++) {
                        lut_data[clut_offset + i] = (i < 3) ? 2 : 0; // 2x2x2 grid for RGB
                    }
                    
                    // CLUT precision (1 or 2 bytes)
                    lut_data[clut_offset + 16] = 2; // 2 bytes per entry
                    lut_data[clut_offset + 17] = 0; lut_data[clut_offset + 18] = 0;
                    
                    // CLUT data (2x2x2 = 8 grid points, 3 output channels, 2 bytes each = 48 bytes)
                    for (size_t i = 0; i < 48 && clut_offset + 20 + i < size; i++) {
                        lut_data[clut_offset + 20 + i] = data[i % size];
                    }
                }
            }
            
            cmsHPROFILE hLUTPos = cmsOpenProfileFromMem(lut_data, (cmsUInt32Number)size);
            if (hLUTPos) {
                void* lut = cmsReadTag(hLUTPos, cmsSigAToB0Tag);
                cmsCloseProfile(hLUTPos);
            }
            
            free(lut_data);
        }
    }

    // Test 3: Position table with extreme offset values
    if (size >= 400) {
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
            
            // LUT with extreme position table values
            extreme_data[128] = 0; extreme_data[129] = 0;
            extreme_data[130] = 0; extreme_data[131] = 1;
            
            memcpy(extreme_data + 132, "A2B0", 4);
            extreme_data[136] = 0; extreme_data[137] = 0;
            extreme_data[138] = 0; extreme_data[139] = 200;
            extreme_data[140] = 0; extreme_data[141] = 0;
            extreme_data[142] = 0; extreme_data[143] = 100; // Size
            
            if (size >= 300) {
                memcpy(extreme_data + 200, "mft2", 4);
                extreme_data[204] = 0; extreme_data[205] = 0;
                extreme_data[206] = 0; extreme_data[207] = 0;
                
                extreme_data[208] = 3; // Input channels
                extreme_data[209] = 3; // Output channels
                extreme_data[210] = 0; extreme_data[211] = 0; // Reserved
                
                // Test 1: Maximum offset values
                extreme_data[212] = 0xFF; extreme_data[213] = 0xFF;
                extreme_data[214] = 0xFF; extreme_data[215] = 0xFF; // B curves at max offset
                
                extreme_data[216] = 0; extreme_data[217] = 0;
                extreme_data[218] = 0; extreme_data[219] = 0; // Matrix at 0
                
                extreme_data[220] = 0xFF; extreme_data[221] = 0xFF;
                extreme_data[222] = 0xFF; extreme_data[223] = 0xFE; // M curves at max-1
                
                extreme_data[224] = 0x80; extreme_data[225] = 0x00;
                extreme_data[226] = 0x00; extreme_data[227] = 0x00; // CLUT at large offset
                
                extreme_data[228] = 0; extreme_data[229] = 0;
                extreme_data[230] = 0; extreme_data[231] = 1; // A curves at offset 1
            }
            
            cmsHPROFILE hExtreme = cmsOpenProfileFromMem(extreme_data, (cmsUInt32Number)size);
            if (hExtreme) {
                void* lut = cmsReadTag(hExtreme, cmsSigAToB0Tag);
                cmsCloseProfile(hExtreme);
            }
            
            free(extreme_data);
        }
    }

    // Test 4: Position table with overlapping offsets
    if (size >= 600) {
        uint8_t *overlap_data = malloc(size);
        if (overlap_data) {
            memcpy(overlap_data, data, size);
            
            // Basic setup
            overlap_data[0] = (size >> 24) & 0xFF;
            overlap_data[1] = (size >> 16) & 0xFF;
            overlap_data[2] = (size >> 8) & 0xFF;
            overlap_data[3] = size & 0xFF;
            
            memcpy(overlap_data + 12, "mntr", 4);
            memcpy(overlap_data + 16, "RGB ", 4);
            memcpy(overlap_data + 20, "XYZ ", 4);
            
            overlap_data[128] = 0; overlap_data[129] = 0;
            overlap_data[130] = 0; overlap_data[131] = 1;
            
            memcpy(overlap_data + 132, "A2B0", 4);
            overlap_data[136] = 0; overlap_data[137] = 0;
            overlap_data[138] = 0; overlap_data[139] = 200;
            
            uint32_t lut_size = size - 200 - 50;
            if (lut_size > size) lut_size = 200;
            overlap_data[140] = (lut_size >> 24) & 0xFF;
            overlap_data[141] = (lut_size >> 16) & 0xFF;
            overlap_data[142] = (lut_size >> 8) & 0xFF;
            overlap_data[143] = lut_size & 0xFF;
            
            if (size >= 400) {
                memcpy(overlap_data + 200, "mft2", 4);
                overlap_data[204] = 0; overlap_data[205] = 0;
                overlap_data[206] = 0; overlap_data[207] = 0;
                
                overlap_data[208] = 3; overlap_data[209] = 3;
                overlap_data[210] = 0; overlap_data[211] = 0;
                
                // Create overlapping offsets that might confuse position table parsing
                uint32_t base_offset = 300;
                
                // All curves point to same location
                overlap_data[212] = (base_offset >> 24) & 0xFF;
                overlap_data[213] = (base_offset >> 16) & 0xFF;
                overlap_data[214] = (base_offset >> 8) & 0xFF;
                overlap_data[215] = base_offset & 0xFF; // B curves
                
                overlap_data[216] = 0; overlap_data[217] = 0;
                overlap_data[218] = 0; overlap_data[219] = 0; // Matrix = 0
                
                overlap_data[220] = (base_offset >> 24) & 0xFF;
                overlap_data[221] = (base_offset >> 16) & 0xFF;
                overlap_data[222] = (base_offset >> 8) & 0xFF;
                overlap_data[223] = base_offset & 0xFF; // M curves (same as B)
                
                overlap_data[224] = ((base_offset + 5) >> 24) & 0xFF;
                overlap_data[225] = ((base_offset + 5) >> 16) & 0xFF;
                overlap_data[226] = ((base_offset + 5) >> 8) & 0xFF;
                overlap_data[227] = (base_offset + 5) & 0xFF; // CLUT (overlapping)
                
                overlap_data[228] = ((base_offset + 2) >> 24) & 0xFF;
                overlap_data[229] = ((base_offset + 2) >> 16) & 0xFF;
                overlap_data[230] = ((base_offset + 2) >> 8) & 0xFF;
                overlap_data[231] = (base_offset + 2) & 0xFF; // A curves (overlapping)
                
                // Put minimal curve data at base offset
                if (base_offset + 20 < size) {
                    memcpy(overlap_data + base_offset, "curv", 4);
                    overlap_data[base_offset + 4] = 0; overlap_data[base_offset + 5] = 0;
                    overlap_data[base_offset + 6] = 0; overlap_data[base_offset + 7] = 0;
                    overlap_data[base_offset + 8] = 0; overlap_data[base_offset + 9] = 0;
                    overlap_data[base_offset + 10] = 0; overlap_data[base_offset + 11] = 1; // Identity
                    
                    // Fill rest with fuzz data
                    for (size_t i = 12; i < 20 && base_offset + i < size; i++) {
                        overlap_data[base_offset + i] = data[i % size];
                    }
                }
            }
            
            cmsHPROFILE hOverlap = cmsOpenProfileFromMem(overlap_data, (cmsUInt32Number)size);
            if (hOverlap) {
                void* lut = cmsReadTag(hOverlap, cmsSigAToB0Tag);
                cmsCloseProfile(hOverlap);
            }
            
            free(overlap_data);
        }
    }

    // Test 5: Position table with backward offsets
    if (size >= 300) {
        uint8_t *backward_data = malloc(size);
        if (backward_data) {
            memcpy(backward_data, data, size);
            
            // Basic setup
            backward_data[0] = (size >> 24) & 0xFF;
            backward_data[1] = (size >> 16) & 0xFF;
            backward_data[2] = (size >> 8) & 0xFF;
            backward_data[3] = size & 0xFF;
            
            memcpy(backward_data + 12, "mntr", 4);
            memcpy(backward_data + 16, "RGB ", 4);
            memcpy(backward_data + 20, "XYZ ", 4);
            
            backward_data[128] = 0; backward_data[129] = 0;
            backward_data[130] = 0; backward_data[131] = 1;
            
            memcpy(backward_data + 132, "A2B0", 4);
            backward_data[136] = 0; backward_data[137] = 0;
            backward_data[138] = 0; backward_data[139] = 200;
            backward_data[140] = 0; backward_data[141] = 0;
            backward_data[142] = 0; backward_data[143] = 80;
            
            if (size >= 280) {
                memcpy(backward_data + 200, "mft2", 4);
                backward_data[204] = 0; backward_data[205] = 0;
                backward_data[206] = 0; backward_data[207] = 0;
                
                backward_data[208] = 3; backward_data[209] = 3;
                backward_data[210] = 0; backward_data[211] = 0;
                
                // Create backward offsets (later offset comes before earlier)
                
                // B curves at offset 250
                backward_data[212] = 0; backward_data[213] = 0;
                backward_data[214] = 0; backward_data[215] = 250;
                
                backward_data[216] = 0; backward_data[217] = 0;
                backward_data[218] = 0; backward_data[219] = 0; // No matrix
                
                // M curves at offset 240 (before B curves)
                backward_data[220] = 0; backward_data[221] = 0;
                backward_data[222] = 0; backward_data[223] = 240;
                
                // CLUT at offset 270 (after B)
                backward_data[224] = 0; backward_data[225] = 0;
                backward_data[226] = 0; backward_data[227] = 270;
                
                // A curves at offset 230 (before M curves)
                backward_data[228] = 0; backward_data[229] = 0;
                backward_data[230] = 0; backward_data[231] = 230;
                
                // Put minimal data at each offset
                if (size > 275) {
                    // A curves at 230
                    memcpy(backward_data + 230, "curv", 4);
                    backward_data[234] = 0; backward_data[235] = 0;
                    backward_data[236] = 0; backward_data[237] = 0;
                    backward_data[238] = 0; backward_data[239] = 1;
                    
                    // M curves at 240  
                    memcpy(backward_data + 240, "curv", 4);
                    backward_data[244] = 0; backward_data[245] = 0;
                    backward_data[246] = 0; backward_data[247] = 0;
                    backward_data[248] = 0; backward_data[249] = 1;
                    
                    // B curves at 250
                    memcpy(backward_data + 250, "curv", 4);
                    backward_data[254] = 0; backward_data[255] = 0;
                    backward_data[256] = 0; backward_data[257] = 0;
                    backward_data[258] = 0; backward_data[259] = 1;
                    
                    // CLUT at 270
                    for (int i = 0; i < 16; i++) {
                        backward_data[270 + i] = (i < 3) ? 2 : 0;
                    }
                }
            }
            
            cmsHPROFILE hBackward = cmsOpenProfileFromMem(backward_data, (cmsUInt32Number)size);
            if (hBackward) {
                void* lut = cmsReadTag(hBackward, cmsSigAToB0Tag);
                cmsCloseProfile(hBackward);
            }
            
            free(backward_data);
        }
    }

    // Test 6: Position table with zero offsets and sizes
    if (size >= 250) {
        uint8_t *zero_data = malloc(size);
        if (zero_data) {
            memcpy(zero_data, data, size);
            
            // Basic setup
            zero_data[0] = (size >> 24) & 0xFF;
            zero_data[1] = (size >> 16) & 0xFF;
            zero_data[2] = (size >> 8) & 0xFF;
            zero_data[3] = size & 0xFF;
            
            memcpy(zero_data + 12, "mntr", 4);
            memcpy(zero_data + 16, "RGB ", 4);
            memcpy(zero_data + 20, "XYZ ", 4);
            
            zero_data[128] = 0; zero_data[129] = 0;
            zero_data[130] = 0; zero_data[131] = 1;
            
            memcpy(zero_data + 132, "A2B0", 4);
            zero_data[136] = 0; zero_data[137] = 0;
            zero_data[138] = 0; zero_data[139] = 200;
            zero_data[140] = 0; zero_data[141] = 0;
            zero_data[142] = 0; zero_data[143] = 50;
            
            if (size >= 250) {
                memcpy(zero_data + 200, "mft2", 4);
                zero_data[204] = 0; zero_data[205] = 0;
                zero_data[206] = 0; zero_data[207] = 0;
                
                zero_data[208] = 3; zero_data[209] = 3;
                zero_data[210] = 0; zero_data[211] = 0;
                
                // All position table entries are zero
                for (int i = 212; i < 232; i++) {
                    zero_data[i] = 0;
                }
            }
            
            cmsHPROFILE hZero = cmsOpenProfileFromMem(zero_data, (cmsUInt32Number)size);
            if (hZero) {
                void* lut = cmsReadTag(hZero, cmsSigAToB0Tag);
                cmsCloseProfile(hZero);
            }
            
            free(zero_data);
        }
    }

    return 0;
}