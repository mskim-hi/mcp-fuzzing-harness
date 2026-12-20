#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <setjmp.h>
#include <signal.h>

#include "png.h"

// Function prototypes for individual harnesses
extern int png_read_image_fuzzer(const uint8_t *data, size_t size);
extern int png_process_data_fuzzer(const uint8_t *data, size_t size);
extern int png_set_text_fuzzer(const uint8_t *data, size_t size);
extern int png_image_begin_read_from_memory_fuzzer(const uint8_t *data, size_t size);
extern int png_write_chunk_fuzzer(const uint8_t *data, size_t size);
extern int png_read_info_fuzzer(const uint8_t *data, size_t size);
extern int png_set_IHDR_fuzzer(const uint8_t *data, size_t size);
extern int png_write_info_fuzzer(const uint8_t *data, size_t size);
extern int png_set_PLTE_fuzzer(const uint8_t *data, size_t size);
extern int png_set_unknown_chunks_fuzzer(const uint8_t *data, size_t size);
extern int png_write_image_fuzzer(const uint8_t *data, size_t size);
extern int png_read_png_fuzzer(const uint8_t *data, size_t size);
extern int png_set_tRNS_fuzzer(const uint8_t *data, size_t size);
extern int png_image_finish_read_fuzzer(const uint8_t *data, size_t size);
extern int png_read_row_fuzzer(const uint8_t *data, size_t size);
extern int png_write_png_fuzzer(const uint8_t *data, size_t size);
extern int png_write_row_fuzzer(const uint8_t *data, size_t size);
extern int png_get_PLTE_fuzzer(const uint8_t *data, size_t size);
extern int png_get_text_fuzzer(const uint8_t *data, size_t size);
extern int png_image_write_to_memory_fuzzer(const uint8_t *data, size_t size);

// Array of fuzzer functions
typedef int (*fuzzer_func_t)(const uint8_t *data, size_t size);

static fuzzer_func_t fuzzers[] = {
    png_read_image_fuzzer,
    png_process_data_fuzzer,
    png_set_text_fuzzer,
    png_image_begin_read_from_memory_fuzzer,
    png_write_chunk_fuzzer,
    png_read_info_fuzzer,
    png_set_IHDR_fuzzer,
    png_write_info_fuzzer,
    png_set_PLTE_fuzzer,
    png_set_unknown_chunks_fuzzer,
    png_write_image_fuzzer,
    png_read_png_fuzzer,
    png_set_tRNS_fuzzer,
    png_image_finish_read_fuzzer,
    png_read_row_fuzzer,
    png_write_png_fuzzer,
    png_write_row_fuzzer,
    png_get_PLTE_fuzzer,
    png_get_text_fuzzer,
    png_image_write_to_memory_fuzzer
};

static const char* fuzzer_names[] = {
    "png_read_image",
    "png_process_data",
    "png_set_text",
    "png_image_begin_read_from_memory",
    "png_write_chunk",
    "png_read_info",
    "png_set_IHDR", 
    "png_write_info",
    "png_set_PLTE",
    "png_set_unknown_chunks",
    "png_write_image",
    "png_read_png",
    "png_set_tRNS",
    "png_image_finish_read",
    "png_read_row",
    "png_write_png",
    "png_write_row",
    "png_get_PLTE",
    "png_get_text",
    "png_image_write_to_memory"
};

#define NUM_FUZZERS (sizeof(fuzzers) / sizeof(fuzzers[0]))

// Global counters for statistics
static unsigned long long total_runs = 0;
static unsigned long long fuzzer_runs[NUM_FUZZERS] = {0};
static unsigned long long fuzzer_crashes[NUM_FUZZERS] = {0};
static unsigned long long total_crashes = 0;

// Global crash recovery state
static jmp_buf crash_recovery_buf;
static volatile int in_crash_recovery = 0;

// Safe wrapper for individual fuzzer execution
static int run_fuzzer_safely(uint8_t fuzzer_index, const uint8_t *data, size_t size) {
    // Set up crash recovery point
    if (setjmp(crash_recovery_buf) != 0) {
        // We returned here due to a crash
        if (in_crash_recovery) {
            fuzzer_crashes[fuzzer_index]++;
            total_crashes++;
            
            // Log crash information
            if (total_crashes % 100 == 1) {  // Log every 100th crash
                fprintf(stderr, "[ALFHA] Crash #%llu in %s (total crashes: %llu)\n", 
                       fuzzer_crashes[fuzzer_index], fuzzer_names[fuzzer_index], total_crashes);
            }
            
            in_crash_recovery = 0;
            return 0; // Return normally to continue fuzzing
        }
    }
    
    // Mark that we're in the protected section
    in_crash_recovery = 1;
    
    // Run the selected fuzzer
    int result = fuzzers[fuzzer_index](data, size);
    
    // If we get here, no crash occurred
    in_crash_recovery = 0;
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // Use first byte to select which fuzzer to run
    uint8_t fuzzer_index = data[0] % NUM_FUZZERS;
    
    // Pass remaining data to selected fuzzer
    const uint8_t *fuzzer_data = (size > 1) ? data + 1 : data;
    size_t fuzzer_size = (size > 1) ? size - 1 : 0;
    
    total_runs++;
    fuzzer_runs[fuzzer_index]++;
    
    // Run the selected fuzzer with crash protection
    int result = run_fuzzer_safely(fuzzer_index, fuzzer_data, fuzzer_size);
    
    // Print periodic statistics
    if (total_runs % 10000 == 0) {
        fprintf(stderr, "[ALFHA] Total runs: %llu, Total crashes: %llu\n", total_runs, total_crashes);
        for (size_t i = 0; i < NUM_FUZZERS; i++) {
            if (fuzzer_runs[i] > 0) {
                fprintf(stderr, "  %s: %llu runs, %llu crashes\n", 
                       fuzzer_names[i], fuzzer_runs[i], fuzzer_crashes[i]);
            }
        }
    }
    
    return result;
}

// Optional: Custom initialization
__attribute__((constructor))
void alfha_init(void) {
    fprintf(stderr, "[ALFHA] Standalone fuzzer initialized with %zu harnesses\n", NUM_FUZZERS);
    for (size_t i = 0; i < NUM_FUZZERS; i++) {
        fprintf(stderr, "  [%zu] %s\n", i, fuzzer_names[i]);
    }
}