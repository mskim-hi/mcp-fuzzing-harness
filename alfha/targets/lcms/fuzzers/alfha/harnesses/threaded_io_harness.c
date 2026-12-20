#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "lcms2.h"

// Custom I/O handler for testing cmsOpenProfileFromIOhandlerTHR
typedef struct {
    cmsIOHANDLER Base;
    const uint8_t* Data;
    size_t Size;
    size_t Position;
} FuzzIOHandler;

static cmsUInt32Number FuzzRead(cmsIOHANDLER* iohandler, void* Buffer, cmsUInt32Number size, cmsUInt32Number count) {
    FuzzIOHandler* fuzz = (FuzzIOHandler*)iohandler;
    
    if (!fuzz || !Buffer) return 0;
    
    size_t totalBytes = (size_t)size * count;
    size_t bytesToRead = totalBytes;
    
    if (fuzz->Position >= fuzz->Size) return 0;
    if (fuzz->Position + bytesToRead > fuzz->Size) {
        bytesToRead = fuzz->Size - fuzz->Position;
    }
    
    memcpy(Buffer, fuzz->Data + fuzz->Position, bytesToRead);
    fuzz->Position += bytesToRead;
    
    return (cmsUInt32Number)(bytesToRead / size);
}

static cmsBool FuzzSeek(cmsIOHANDLER* iohandler, cmsUInt32Number offset) {
    FuzzIOHandler* fuzz = (FuzzIOHandler*)iohandler;
    
    if (!fuzz) return FALSE;
    
    if (offset > fuzz->Size) return FALSE;
    
    fuzz->Position = offset;
    return TRUE;
}

static cmsUInt32Number FuzzTell(cmsIOHANDLER* iohandler) {
    FuzzIOHandler* fuzz = (FuzzIOHandler*)iohandler;
    
    if (!fuzz) return 0;
    
    return (cmsUInt32Number)fuzz->Position;
}

static cmsBool FuzzWrite(cmsIOHANDLER* iohandler, cmsUInt32Number size, const void* Buffer) {
    // Read-only for fuzzing
    return FALSE;
}

static cmsBool FuzzClose(cmsIOHANDLER* iohandler) {
    // Nothing to close for memory-based handler
    return TRUE;
}

static FuzzIOHandler* CreateFuzzIOHandler(const uint8_t* data, size_t size) {
    FuzzIOHandler* fuzz = (FuzzIOHandler*)malloc(sizeof(FuzzIOHandler));
    if (!fuzz) return NULL;
    
    memset(fuzz, 0, sizeof(FuzzIOHandler));
    
    fuzz->Base.Read = FuzzRead;
    fuzz->Base.Seek = FuzzSeek;
    fuzz->Base.Tell = FuzzTell;
    fuzz->Base.Write = FuzzWrite;
    fuzz->Base.Close = FuzzClose;
    fuzz->Base.ReportedSize = (cmsUInt32Number)size;
    
    fuzz->Data = data;
    fuzz->Size = size;
    fuzz->Position = 0;
    
    return fuzz;
}

// Test cmsOpenProfileFromIOhandlerTHR and cmsOpenProfileFromMemTHR for threaded parsing vulnerabilities
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64) {
        return 0;
    }

    // Test 1: Basic threaded profile parsing from memory
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (ctx) {
        cmsHPROFILE hProfile1 = cmsOpenProfileFromMemTHR(ctx, data, (cmsUInt32Number)size);
        if (hProfile1) {
            // Test basic operations in threaded context
            cmsFloat64Number version = cmsGetProfileVersion(hProfile1);
            cmsColorSpaceSignature colorSpace = cmsGetColorSpace(hProfile1);
            cmsColorSpaceSignature pcs = cmsGetPCS(hProfile1);
            
            // Read tags in threaded context
            cmsInt32Number tagCount = cmsGetTagCount(hProfile1);
            for (cmsInt32Number i = 0; i < tagCount && i < 20; i++) {
                cmsTagSignature sig = cmsGetTagSignature(hProfile1, i);
                if (sig != 0) {
                    void* tagData = cmsReadTag(hProfile1, sig);
                }
            }
            
            // Test profile info in threaded context
            wchar_t* text;
            cmsInt32Number len = cmsGetProfileInfo(hProfile1, cmsInfoDescription, "en", "US", NULL, 0);
            if (len > 0 && len < 0x1000) {
                text = (wchar_t*)malloc(len);
                if (text) {
                    cmsGetProfileInfo(hProfile1, cmsInfoDescription, "en", "US", text, len);
                    free(text);
                }
            }
            
            // Use variables to avoid warnings
            (void)version; (void)colorSpace; (void)pcs;
            
            cmsCloseProfile(hProfile1);
        }
        
        cmsDeleteContext(ctx);
    }

    // Test 2: Threaded I/O handler parsing
    if (size >= 128) {
        FuzzIOHandler* fuzzIO = CreateFuzzIOHandler(data, size);
        if (fuzzIO) {
            cmsContext ctx2 = cmsCreateContext(NULL, NULL);
            if (ctx2) {
                cmsHPROFILE hProfile2 = cmsOpenProfileFromIOhandlerTHR(ctx2, (cmsIOHANDLER*)fuzzIO);
                if (hProfile2) {
                    // Test operations through I/O handler
                    cmsColorSpaceSignature cs = cmsGetColorSpace(hProfile2);
                    cmsInt32Number tagCount = cmsGetTagCount(hProfile2);
                    
                    // Test tag reading through I/O handler
                    for (cmsInt32Number i = 0; i < tagCount && i < 15; i++) {
                        cmsTagSignature sig = cmsGetTagSignature(hProfile2, i);
                        if (sig != 0) {
                            void* tagData = cmsReadTag(hProfile2, sig);
                        }
                    }
                    
                    cmsCloseProfile(hProfile2);
                }
                
                cmsDeleteContext(ctx2);
            }
            
            free(fuzzIO);
        }
    }

    // Test 3: Multiple threaded contexts with same data
    if (size >= 256) {
        const int numContexts = 4;
        cmsContext contexts[numContexts];
        cmsHPROFILE profiles[numContexts];
        
        // Create multiple contexts
        for (int i = 0; i < numContexts; i++) {
            contexts[i] = cmsCreateContext(NULL, NULL);
            profiles[i] = NULL;
            
            if (contexts[i]) {
                // Open profile in each context
                profiles[i] = cmsOpenProfileFromMemTHR(contexts[i], data, (cmsUInt32Number)size);
            }
        }
        
        // Test concurrent operations
        for (int i = 0; i < numContexts; i++) {
            if (profiles[i]) {
                // Test different operations on each profile
                switch (i % 4) {
                    case 0:
                        // Test header reading
                        cmsGetProfileVersion(profiles[i]);
                        cmsGetColorSpace(profiles[i]);
                        break;
                    case 1:
                        // Test tag enumeration
                        cmsGetTagCount(profiles[i]);
                        if (cmsGetTagCount(profiles[i]) > 0) {
                            cmsGetTagSignature(profiles[i], 0);
                        }
                        break;
                    case 2:
                        // Test tag reading
                        if (cmsGetTagCount(profiles[i]) > 0) {
                            cmsTagSignature sig = cmsGetTagSignature(profiles[i], 0);
                            if (sig != 0) {
                                cmsReadTag(profiles[i], sig);
                            }
                        }
                        break;
                    case 3:
                        // Test profile info
                        cmsGetProfileInfo(profiles[i], cmsInfoDescription, "en", "US", NULL, 0);
                        break;
                }
            }
        }
        
        // Cleanup
        for (int i = 0; i < numContexts; i++) {
            if (profiles[i]) {
                cmsCloseProfile(profiles[i]);
            }
            if (contexts[i]) {
                cmsDeleteContext(contexts[i]);
            }
        }
    }

    // Test 4: Threaded I/O handler with various seek patterns
    if (size >= 512) {
        FuzzIOHandler* seekIO = CreateFuzzIOHandler(data, size);
        if (seekIO) {
            cmsContext ctx3 = cmsCreateContext(NULL, NULL);
            if (ctx3) {
                // Test various seek operations before opening profile
                FuzzSeek((cmsIOHANDLER*)seekIO, 0);
                FuzzSeek((cmsIOHANDLER*)seekIO, size / 4);
                FuzzSeek((cmsIOHANDLER*)seekIO, size / 2);
                FuzzSeek((cmsIOHANDLER*)seekIO, size - 64);
                FuzzSeek((cmsIOHANDLER*)seekIO, 0); // Reset
                
                cmsHPROFILE hProfile3 = cmsOpenProfileFromIOhandlerTHR(ctx3, (cmsIOHANDLER*)seekIO);
                if (hProfile3) {
                    // Test profile operations after various seeks
                    cmsColorSpaceSignature cs = cmsGetColorSpace(hProfile3);
                    cmsCloseProfile(hProfile3);
                }
                
                cmsDeleteContext(ctx3);
            }
            
            free(seekIO);
        }
    }

    // Test 5: File-based I/O handler testing (creates temporary file)
    if (size >= 128) {
        char temp_filename[] = "/tmp/lcms_thr_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            // Write data to file
            write(fd, data, size);
            close(fd);
            
            cmsContext ctx4 = cmsCreateContext(NULL, NULL);
            if (ctx4) {
                // Open file-based profile in threaded context
                FILE* fp = fopen(temp_filename, "rb");
                if (fp) {
                    cmsIOHANDLER* fileIO = cmsOpenIOhandlerFromFile(ctx4, fp);
                    if (fileIO) {
                        cmsHPROFILE hFileProfile = cmsOpenProfileFromIOhandlerTHR(ctx4, fileIO);
                        if (hFileProfile) {
                            // Test file-based operations in threaded context
                            cmsColorSpaceSignature cs = cmsGetColorSpace(hFileProfile);
                            cmsInt32Number tagCount = cmsGetTagCount(hFileProfile);
                            
                            // Test a few tag reads
                            for (cmsInt32Number i = 0; i < tagCount && i < 5; i++) {
                                cmsTagSignature sig = cmsGetTagSignature(hFileProfile, i);
                                if (sig != 0) {
                                    void* tagData = cmsReadTag(hFileProfile, sig);
                                }
                            }
                            
                            cmsCloseProfile(hFileProfile);
                        }
                        
                        cmsCloseIOhandler(fileIO);
                    }
                    fclose(fp);
                }
                
                cmsDeleteContext(ctx4);
            }
            
            unlink(temp_filename);
        }
    }

    // Test 6: Test with corrupted data in threaded context
    if (size >= 256) {
        uint8_t *corrupted_data = malloc(size);
        if (corrupted_data) {
            memcpy(corrupted_data, data, size);
            
            // Introduce various corruptions
            if (size >= 128) {
                // Corrupt profile size
                corrupted_data[0] = 0xFF;
                corrupted_data[1] = 0xFF;
                corrupted_data[2] = 0xFF;
                corrupted_data[3] = 0xFF;
            }
            
            cmsContext ctx5 = cmsCreateContext(NULL, NULL);
            if (ctx5) {
                // Test corrupted data in threaded memory parsing
                cmsHPROFILE hCorrupted1 = cmsOpenProfileFromMemTHR(ctx5, corrupted_data, (cmsUInt32Number)size);
                if (hCorrupted1) {
                    cmsGetColorSpace(hCorrupted1);
                    cmsCloseProfile(hCorrupted1);
                }
                
                // Test corrupted data through I/O handler
                FuzzIOHandler* corruptIO = CreateFuzzIOHandler(corrupted_data, size);
                if (corruptIO) {
                    cmsHPROFILE hCorrupted2 = cmsOpenProfileFromIOhandlerTHR(ctx5, (cmsIOHANDLER*)corruptIO);
                    if (hCorrupted2) {
                        cmsGetColorSpace(hCorrupted2);
                        cmsCloseProfile(hCorrupted2);
                    }
                    free(corruptIO);
                }
                
                cmsDeleteContext(ctx5);
            }
            
            free(corrupted_data);
        }
    }

    // Test 7: Transform creation in threaded contexts
    if (size >= 64) {
        cmsContext ctx6 = cmsCreateContext(NULL, NULL);
        if (ctx6) {
            cmsHPROFILE hFuzzProfile = cmsOpenProfileFromMemTHR(ctx6, data, (cmsUInt32Number)size);
            if (hFuzzProfile) {
                cmsHPROFILE hsRGB = cmsCreate_sRGBProfileTHR(ctx6);
                if (hsRGB) {
                    cmsColorSpaceSignature cs = cmsGetColorSpace(hFuzzProfile);
                    cmsUInt32Number inputFormat = TYPE_RGB_8;
                    
                    // Determine format from color space
                    switch (cs) {
                        case cmsSigRgbData: inputFormat = TYPE_RGB_8; break;
                        case cmsSigCmykData: inputFormat = TYPE_CMYK_8; break;
                        case cmsSigLabData: inputFormat = TYPE_Lab_8; break;
                        case cmsSigGrayData: inputFormat = TYPE_GRAY_8; break;
                        default: inputFormat = TYPE_RGB_8; break;
                    }
                    
                    // Create transform in threaded context
                    cmsHTRANSFORM hTransform = cmsCreateTransformTHR(ctx6,
                        hFuzzProfile, inputFormat,
                        hsRGB, TYPE_RGB_8,
                        INTENT_PERCEPTUAL, 0);
                    
                    if (hTransform) {
                        // Test transform in threaded context
                        uint8_t input[16] = {0};
                        uint8_t output[16] = {0};
                        
                        size_t channels = T_CHANNELS(inputFormat);
                        for (size_t i = 0; i < channels && i < 16 && i < size; i++) {
                            input[i] = data[i];
                        }
                        
                        cmsDoTransform(hTransform, input, output, 1);
                        cmsDeleteTransform(hTransform);
                    }
                    
                    cmsCloseProfile(hsRGB);
                }
                cmsCloseProfile(hFuzzProfile);
            }
            cmsDeleteContext(ctx6);
        }
    }

    return 0;
}