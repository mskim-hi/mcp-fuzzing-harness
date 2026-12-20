#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "png.h"

int png_image_write_to_memory_fuzzer(const uint8_t *data, size_t size) {
    if (size < 50) {
        return 0;
    }

    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;

    size_t offset = 0;
    
    image.width = ((data[offset] << 8) | data[offset + 1]) % 1024 + 1;
    image.height = ((data[offset + 2] << 8) | data[offset + 3]) % 1024 + 1;
    offset += 4;
    
    png_uint_32 format_flags[] = {
        PNG_FORMAT_GRAY,
        PNG_FORMAT_GA,
        PNG_FORMAT_RGB,
        PNG_FORMAT_RGBA,
        PNG_FORMAT_ARGB,
        PNG_FORMAT_BGR,
        PNG_FORMAT_BGRA,
        PNG_FORMAT_ABGR
    };
    
    image.format = format_flags[data[offset] % 8];
    offset++;
    
    if (data[offset] & 0x01) image.format |= PNG_FORMAT_FLAG_LINEAR;
    if (data[offset] & 0x02) image.format |= PNG_FORMAT_FLAG_COLORMAP;
    if (data[offset] & 0x04) image.format |= PNG_FORMAT_FLAG_ALPHA;
    offset++;
    
    if (image.width > 512 || image.height > 512) {
        return 0;
    }
    
    size_t input_buffer_size = PNG_IMAGE_SIZE(image);
    if (input_buffer_size == 0 || input_buffer_size > 16 * 1024 * 1024) {
        return 0;
    }
    
    void *input_buffer = malloc(input_buffer_size);
    if (!input_buffer) {
        return 0;
    }
    
    for (size_t i = 0; i < input_buffer_size; i++) {
        if (offset < size) {
            ((uint8_t*)input_buffer)[i] = data[offset++];
        } else {
            ((uint8_t*)input_buffer)[i] = (i * 13) % 256;
        }
    }
    
    png_int_32 row_stride = 0;
    if (offset < size && (data[offset] & 0x01)) {
        row_stride = (data[offset + 1] << 8) | data[offset + 2];
        if (row_stride < 0) row_stride = -row_stride;
        row_stride = row_stride % (int)(PNG_IMAGE_ROW_STRIDE(image) * 2);
        offset += 3;
    }
    
    void *colormap = NULL;
    if ((image.format & PNG_FORMAT_FLAG_COLORMAP) && offset < size && (data[offset] & 0x01)) {
        size_t colormap_size = PNG_IMAGE_COLORMAP_SIZE(image);
        if (colormap_size > 0 && colormap_size <= 2048) {
            colormap = malloc(colormap_size);
            if (colormap) {
                for (size_t i = 0; i < colormap_size; i++) {
                    if (offset < size) {
                        ((uint8_t*)colormap)[i] = data[offset++];
                    } else {
                        ((uint8_t*)colormap)[i] = (i * 17) % 256;
                    }
                }
            }
        }
        offset++;
    }
    
    int convert_to_8bit = (offset < size) ? (data[offset] & 0x01) : 0;
    offset++;
    
    png_alloc_size_t memory_bytes = 0;
    
    int result1 = png_image_write_to_memory(&image, NULL, &memory_bytes, 
                                           convert_to_8bit, input_buffer, 
                                           row_stride, colormap);
    
    if (result1 && memory_bytes > 0 && memory_bytes <= 32 * 1024 * 1024) {
        void *output_memory = malloc(memory_bytes);
        if (output_memory) {
            png_alloc_size_t actual_bytes = memory_bytes;
            
            int result2 = png_image_write_to_memory(&image, output_memory, &actual_bytes,
                                                   convert_to_8bit, input_buffer,
                                                   row_stride, colormap);
            
            if (result2) {
                if (actual_bytes > memory_bytes) {
                    volatile int size_overflow = 1;
                    (void)size_overflow;
                }
                
                if (actual_bytes > 0) {
                    volatile uint8_t *buffer = (volatile uint8_t*)output_memory;
                    volatile uint8_t first_byte = buffer[0];
                    volatile uint8_t last_byte = buffer[actual_bytes - 1];
                    (void)first_byte; (void)last_byte;
                    
                    for (size_t i = 0; i < actual_bytes && i < 64; i += 16) {
                        volatile uint8_t sample = buffer[i];
                        (void)sample;
                    }
                }
                
                png_alloc_size_t test_bytes = memory_bytes / 2;
                int result3 = png_image_write_to_memory(&image, output_memory, &test_bytes,
                                                       convert_to_8bit, input_buffer,
                                                       row_stride, colormap);
                
                if (result3 && test_bytes > memory_bytes) {
                    volatile int insufficient_buffer_succeeded = 1;
                    (void)insufficient_buffer_succeeded;
                }
                
                memset(output_memory, 0xAA, memory_bytes);
                png_alloc_size_t overwrite_bytes = memory_bytes;
                int result4 = png_image_write_to_memory(&image, output_memory, &overwrite_bytes,
                                                       convert_to_8bit, input_buffer,
                                                       row_stride, colormap);
                
                if (result4 && overwrite_bytes != actual_bytes) {
                    volatile int size_inconsistency = 1;
                    (void)size_inconsistency;
                }
            }
            
            free(output_memory);
        }
    }
    
    png_alloc_size_t zero_bytes = 0;
    int result_zero = png_image_write_to_memory(&image, NULL, &zero_bytes,
                                               convert_to_8bit, input_buffer,
                                               row_stride, colormap);
    
    if (result_zero && zero_bytes != memory_bytes) {
        volatile int size_calculation_inconsistency = 1;
        (void)size_calculation_inconsistency;
    }
    
    if (colormap) free(colormap);
    free(input_buffer);
    
    return 0;
}