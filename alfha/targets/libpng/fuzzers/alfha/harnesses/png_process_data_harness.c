#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

static void info_callback(png_structp png_ptr, png_infop info) {
    png_uint_32 width = png_get_image_width(png_ptr, info);
    png_uint_32 height = png_get_image_height(png_ptr, info);
    
    if (width > 4096 || height > 4096) {
        png_error(png_ptr, "Image dimensions too large");
    }
}

static void row_callback(png_structp png_ptr, png_bytep new_row, png_uint_32 row_num, int pass) {
    (void)png_ptr;
    (void)new_row;
    (void)row_num;
    (void)pass;
}

static void end_callback(png_structp png_ptr, png_infop info) {
    (void)png_ptr;
    (void)info;
}

int png_process_data_fuzzer(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    jmp_buf png_jmpbuf;

    png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        return 0;
    }

    info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr))) {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        return 0;
    }

    
    png_set_progressive_read_fn(png_ptr, NULL, info_callback, row_callback, end_callback);

    const uint8_t *current_data = data;
    size_t remaining_size = size;
    size_t chunk_size = 1024;

    while (remaining_size > 0) {
        size_t process_size = (remaining_size < chunk_size) ? remaining_size : chunk_size;
        
        png_process_data(png_ptr, info_ptr, (png_bytep)current_data, process_size);
        
        current_data += process_size;
        remaining_size -= process_size;
        
        if (chunk_size > 1) {
            chunk_size /= 2;
        }
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}