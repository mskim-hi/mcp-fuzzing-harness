#include <stdio.h>
#include <stdlib.h>
#include "lcms2.h"

int main() {
    printf("Testing LCMS2 coverage...\n");
    
    // Simple LCMS2 function calls
    cmsHPROFILE profile = cmsCreate_sRGBProfile();
    if (profile) {
        printf("sRGB profile created\n");
        
        // Get some profile info
        cmsColorSpaceSignature space = cmsGetColorSpace(profile);
        cmsUInt32Number version = cmsGetProfileVersion(profile);
        
        printf("Color space: %d, Version: %d\n", space, version);
        
        cmsCloseProfile(profile);
    }
    
    printf("Test completed\n");
    return 0;
}