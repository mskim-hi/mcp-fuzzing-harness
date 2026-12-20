#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

int png_set_IHDR_fuzzer(const uint8_t *data, size_t size) {
    if (size < 13) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    jmp_buf png_jmpbuf;

    png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr) {
        return 0;
    }

    info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr) {
        png_destroy_write_struct(&png_ptr, NULL);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr))) {
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }


    png_uint_32 width = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
    png_uint_32 height = (data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7];
    
    width = (width % 8192) + 1;
    height = (height % 8192) + 1;
    
    int bit_depth_values[] = {1, 2, 4, 8, 16};
    int bit_depth = bit_depth_values[data[8] % 5];
    
    int color_type_values[] = {0, 2, 3, 4, 6};
    int color_type = color_type_values[data[9] % 5];
    
    if (color_type == 0) {
    } else if (color_type == 2) {
        if (bit_depth < 8) bit_depth = 8;
    } else if (color_type == 3) {
        if (bit_depth > 8) bit_depth = 8;
    } else if (color_type == 4) {
        if (bit_depth < 8) bit_depth = 8;
    } else if (color_type == 6) {
        if (bit_depth < 8) bit_depth = 8;
    }
    
    int interlace_type = data[10] % 2;
    int compression_type = data[11] % 1;
    int filter_type = data[12] % 1;

    png_set_IHDR(png_ptr, info_ptr, width, height, bit_depth, color_type, 
                 interlace_type, compression_type, filter_type);

    png_uint_32 check_width = png_get_image_width(png_ptr, info_ptr);
    png_uint_32 check_height = png_get_image_height(png_ptr, info_ptr);
    png_byte check_bit_depth = png_get_bit_depth(png_ptr, info_ptr);
    png_byte check_color_type = png_get_color_type(png_ptr, info_ptr);

    if (check_width == width && check_height == height && 
        check_bit_depth == bit_depth && check_color_type == color_type) {
    }

    png_destroy_write_struct(&png_ptr, &info_ptr);
    return 0;
}