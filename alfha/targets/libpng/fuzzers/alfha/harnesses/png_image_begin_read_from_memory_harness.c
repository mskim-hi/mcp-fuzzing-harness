#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "png.h"

int png_image_begin_read_from_memory_fuzzer(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;

    if (png_image_begin_read_from_memory(&image, data, size)) {
        if (image.width > 0 && image.height > 0 && 
            image.width <= 4096 && image.height <= 4096) {
            
            image.format = PNG_FORMAT_RGBA;
            
            size_t buffer_size = PNG_IMAGE_SIZE(image);
            if (buffer_size > 0 && buffer_size <= 64 * 1024 * 1024) {
                void *buffer = malloc(buffer_size);
                if (buffer) {
                    if (png_image_finish_read(&image, NULL, buffer, 0, NULL)) {
                    }
                    free(buffer);
                }
            }
        }
        
        png_image_free(&image);
    }
    
    return 0;
}