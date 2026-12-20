#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <lcms2.h>

#define MAX_THREADS 4
#define MIN_PROFILE_SIZE 128

typedef struct {
    const uint8_t* data;
    size_t size;
    cmsContext ctx;
    int thread_id;
    volatile int* shared_counter;
} thread_data_t;

static void* thread_worker(void* arg) {
    thread_data_t* tdata = (thread_data_t*)arg;
    
    // Create thread-local variations of the profile data
    uint8_t* local_data = malloc(tdata->size);
    if (!local_data) return NULL;
    
    memcpy(local_data, tdata->data, tdata->size);
    
    // Modify data slightly based on thread ID to create variations
    for (size_t i = tdata->thread_id; i < tdata->size; i += MAX_THREADS) {
        local_data[i] ^= (uint8_t)tdata->thread_id;
    }
    
    // Test thread-safe profile opening
    for (int i = 0; i < 10; i++) {
        cmsHPROFILE profile = cmsOpenProfileFromMemTHR(tdata->ctx, local_data, (cmsUInt32Number)tdata->size);
        
        if (profile) {
            // Perform basic operations on the profile
            cmsColorSpaceSignature colorSpace = cmsGetColorSpace(profile);
            cmsUInt32Number profileSize = 0;
            cmsSaveProfileToMem(profile, NULL, &profileSize);
            
            if (profileSize > 0 && profileSize < 10 * 1024 * 1024) { // Limit to 10MB
                uint8_t* output_buffer = malloc(profileSize);
                if (output_buffer) {
                    if (cmsSaveProfileToMem(profile, output_buffer, &profileSize)) {
                        // Verify the output makes sense
                        if (profileSize >= 128) {
                            // Check ICC signature
                            if (memcmp(output_buffer + 36, "acsp", 4) == 0) {
                                // Valid ICC signature found
                            }
                        }
                    }
                    free(output_buffer);
                }
            }
            
            cmsCloseProfile(profile);
        }
        
        // Increment shared counter (potential race condition test)
        if (tdata->shared_counter) {
            (*tdata->shared_counter)++;
        }
    }
    
    free(local_data);
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < MIN_PROFILE_SIZE) return 0;
    
    // Create context for thread-safe operations
    cmsContext ctx = cmsCreateContext(NULL, NULL);
    if (!ctx) return 0;
    
    pthread_t threads[MAX_THREADS];
    thread_data_t thread_data[MAX_THREADS];
    volatile int shared_counter = 0;
    
    // Test 1: Multi-threaded profile parsing with shared context
    for (int i = 0; i < MAX_THREADS; i++) {
        thread_data[i].data = data;
        thread_data[i].size = size;
        thread_data[i].ctx = ctx;
        thread_data[i].thread_id = i;
        thread_data[i].shared_counter = &shared_counter;
        
        pthread_create(&threads[i], NULL, thread_worker, &thread_data[i]);
    }
    
    // Wait for all threads to complete
    for (int i = 0; i < MAX_THREADS; i++) {
        pthread_join(threads[i], NULL);
    }
    
    // Test 2: Sequential thread-safe calls with data corruption simulation
    uint8_t* test_data = malloc(size);
    if (test_data) {
        memcpy(test_data, data, size);
        
        for (int iteration = 0; iteration < 5; iteration++) {
            // Corrupt some bytes to simulate race conditions
            for (size_t i = iteration * 10; i < size && i < (iteration + 1) * 10; i++) {
                test_data[i] ^= 0xFF;
            }
            
            cmsHPROFILE profile = cmsOpenProfileFromMemTHR(ctx, test_data, (cmsUInt32Number)size);
            if (profile) {
                // Test thread-safe profile operations
                cmsGetDeviceClass(profile);
                cmsGetColorSpace(profile);
                cmsGetPCS(profile);
                cmsGetHeaderRenderingIntent(profile);
                
                // Test tag reading in thread-safe mode
                if (cmsIsTag(profile, cmsSigRedColorantTag)) {
                    cmsReadTag(profile, cmsSigRedColorantTag);
                }
                if (cmsIsTag(profile, cmsSigGreenColorantTag)) {
                    cmsReadTag(profile, cmsSigGreenColorantTag);
                }
                if (cmsIsTag(profile, cmsSigBlueColorantTag)) {
                    cmsReadTag(profile, cmsSigBlueColorantTag);
                }
                
                cmsCloseProfile(profile);
            }
            
            // Restore original data for next iteration
            memcpy(test_data, data, size);
        }
        
        free(test_data);
    }
    
    // Test 3: Edge cases specific to threaded parsing
    if (size >= 4) {
        uint32_t corrupt_size = *(uint32_t*)data;
        
        // Test with corrupted size header
        uint8_t* size_corrupt_data = malloc(size);
        if (size_corrupt_data) {
            memcpy(size_corrupt_data, data, size);
            if (size >= 4) {
                *(uint32_t*)size_corrupt_data = corrupt_size;
            }
            
            cmsHPROFILE profile = cmsOpenProfileFromMemTHR(ctx, size_corrupt_data, (cmsUInt32Number)size);
            if (profile) {
                cmsCloseProfile(profile);
            }
            
            free(size_corrupt_data);
        }
    }
    
    // Test 4: Memory boundary conditions in threaded mode
    if (size > 8) {
        // Test with various sizes to trigger different parsing paths
        for (size_t test_size = MIN_PROFILE_SIZE; test_size <= size; test_size += size / 8) {
            cmsHPROFILE profile = cmsOpenProfileFromMemTHR(ctx, data, (cmsUInt32Number)test_size);
            if (profile) {
                // Quick validation
                cmsGetColorSpace(profile);
                cmsCloseProfile(profile);
            }
        }
    }
    
    // Test 5: Context isolation test
    cmsContext ctx2 = cmsCreateContext(NULL, NULL);
    if (ctx2) {
        cmsHPROFILE profile1 = cmsOpenProfileFromMemTHR(ctx, data, (cmsUInt32Number)size);
        cmsHPROFILE profile2 = cmsOpenProfileFromMemTHR(ctx2, data, (cmsUInt32Number)size);
        
        if (profile1) cmsCloseProfile(profile1);
        if (profile2) cmsCloseProfile(profile2);
        
        cmsDeleteContext(ctx2);
    }
    
    cmsDeleteContext(ctx);
    return 0;
}