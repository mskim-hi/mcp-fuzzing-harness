#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "lcms2.h"
#include "lcms2_plugin.h"

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size == 0 || Size > 1024 * 1024) {
        return 0;
    }

    cmsHPROFILE hProfile = cmsOpenProfileFromMem(Data, (cmsUInt32Number)Size);
    if (hProfile == NULL) {
        return 0;
    }

    cmsInt32Number tagCount = cmsGetTagCount(hProfile);
    for (cmsInt32Number i = 0; i < tagCount; i++) {
        cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
        void* tag = cmsReadTag(hProfile, sig);
        (void)tag;
    }

    cmsGetProfileInfo(hProfile, cmsInfoDescription, "en", "US", NULL, 0);
    cmsGetProfileInfo(hProfile, cmsInfoManufacturer, "en", "US", NULL, 0);
    cmsGetProfileInfo(hProfile, cmsInfoModel, "en", "US", NULL, 0);
    cmsGetProfileInfo(hProfile, cmsInfoCopyright, "en", "US", NULL, 0);

    cmsGetColorSpace(hProfile);
    cmsGetPCS(hProfile);
    cmsGetDeviceClass(hProfile);
    cmsGetProfileVersion(hProfile);

    cmsCIEXYZ blackPoint;
    cmsDetectBlackPoint(&blackPoint, hProfile, INTENT_PERCEPTUAL, 0);
    cmsDetectTAC(hProfile);

    cmsCloseProfile(hProfile);
    return 0;
}