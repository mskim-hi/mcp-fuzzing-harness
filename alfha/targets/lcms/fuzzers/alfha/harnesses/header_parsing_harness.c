#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "lcms2.h"

// Test _cmsReadHeader function for header parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128) { // ICC profile header is 128 bytes minimum
        return 0;
    }

    // Test 1: Basic profile opening - this exercises _cmsReadHeader internally
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (hProfile) {
        // Test header validation by reading various header fields
        cmsFloat64Number version = cmsGetProfileVersion(hProfile);
        cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile);
        cmsColorSpaceSignature pcs = cmsGetPCS(hProfile);
        cmsProfileClassSignature deviceClass = cmsGetDeviceClass(hProfile);
        
        // Get creation date/time
        struct tm creation_time;
        cmsGetHeaderCreationDateTime(hProfile, &creation_time);
        
        // Get rendering intent
        cmsUInt32Number intent = cmsGetHeaderRenderingIntent(hProfile);
        
        // Get creator signature
        cmsUInt32Number creator = cmsGetHeaderCreator(hProfile);
        
        // Get profile flags
        cmsUInt32Number flags = cmsGetHeaderFlags(hProfile);
        
        // Get manufacturer
        cmsUInt32Number manufacturer = cmsGetHeaderManufacturer(hProfile);
        
        // Get model
        cmsUInt32Number model = cmsGetHeaderModel(hProfile);
        
        // Get attributes
        cmsUInt64Number attributes;
        cmsGetHeaderAttributes(hProfile, &attributes);
        
        // Test profile ID
        cmsUInt8Number profileID[16];
        cmsGetHeaderProfileID(hProfile, profileID);
        
        // Use the variables to avoid warnings
        (void)version; (void)colorSpace; (void)pcs; (void)deviceClass;
        (void)intent; (void)creator; (void)flags; (void)manufacturer;
        (void)model; (void)attributes; (void)profileID;
        
        cmsCloseProfile(hProfile);
    }

    // Test 2: Try with modified header data
    if (size >= 128) {
        uint8_t *modified_data = malloc(size);
        if (modified_data) {
            memcpy(modified_data, data, size);
            
            // Modify critical header fields to test validation
            // Profile size (bytes 0-3)
            if (size >= 4) {
                modified_data[0] = 0xFF;
                modified_data[1] = 0xFF;
                modified_data[2] = 0xFF;
                modified_data[3] = 0xFF;
                cmsHPROFILE hMod1 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod1) cmsCloseProfile(hMod1);
            }
            
            // CMM type (bytes 4-7)
            if (size >= 8) {
                memcpy(modified_data, data, size);
                modified_data[4] = 0x00;
                modified_data[5] = 0x00;
                modified_data[6] = 0x00;
                modified_data[7] = 0x00;
                cmsHPROFILE hMod2 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod2) cmsCloseProfile(hMod2);
            }
            
            // Profile version (bytes 8-11)
            if (size >= 12) {
                memcpy(modified_data, data, size);
                modified_data[8] = 0xFF;
                modified_data[9] = 0xFF;
                modified_data[10] = 0xFF;
                modified_data[11] = 0xFF;
                cmsHPROFILE hMod3 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod3) cmsCloseProfile(hMod3);
            }
            
            // Device class (bytes 12-15)
            if (size >= 16) {
                memcpy(modified_data, data, size);
                modified_data[12] = 0x00;
                modified_data[13] = 0x00;
                modified_data[14] = 0x00;
                modified_data[15] = 0x00;
                cmsHPROFILE hMod4 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod4) cmsCloseProfile(hMod4);
            }
            
            // Color space (bytes 16-19)
            if (size >= 20) {
                memcpy(modified_data, data, size);
                modified_data[16] = 0xFF;
                modified_data[17] = 0xFF;
                modified_data[18] = 0xFF;
                modified_data[19] = 0xFF;
                cmsHPROFILE hMod5 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod5) cmsCloseProfile(hMod5);
            }
            
            // Tag count (bytes 128-131) - corrupt tag table start
            if (size >= 132) {
                memcpy(modified_data, data, size);
                modified_data[128] = 0xFF;
                modified_data[129] = 0xFF;
                modified_data[130] = 0xFF;
                modified_data[131] = 0xFF;
                cmsHPROFILE hMod6 = cmsOpenProfileFromMem(modified_data, (cmsUInt32Number)size);
                if (hMod6) cmsCloseProfile(hMod6);
            }
            
            free(modified_data);
        }
    }

    return 0;
}