#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

struct png_read_context {
    const uint8_t *data;
    size_t size;
    size_t offset;
};

static void png_read_data_callback(png_structp png_ptr, png_bytep data, png_size_t length) {
    struct png_read_context *ctx = (struct png_read_context*)png_get_io_ptr(png_ptr);
    
    if (ctx->offset + length > ctx->size) {
        png_error(png_ptr, "Read beyond buffer end");
        return;
    }
    
    memcpy(data, ctx->data + ctx->offset, length);
    ctx->offset += length;
}

int png_get_PLTE_fuzzer(const uint8_t *data, size_t size) {
    if (size < 33) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    jmp_buf png_jmpbuf;
    struct png_read_context ctx = {data, size, 0};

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

    png_set_read_fn(png_ptr, &ctx, png_read_data_callback);

    png_read_info(png_ptr, info_ptr);

    png_byte color_type = png_get_color_type(png_ptr, info_ptr);
    
    if (color_type == PNG_COLOR_TYPE_PALETTE || 
        color_type == PNG_COLOR_TYPE_RGB ||
        color_type == PNG_COLOR_TYPE_RGB_ALPHA) {
        
        png_colorp palette = NULL;
        int num_palette = 0;
        
        png_uint_32 result = png_get_PLTE(png_ptr, info_ptr, &palette, &num_palette);
        
        if (result && palette && num_palette > 0) {
            int safe_num = (num_palette > 256) ? 256 : num_palette;
            
            for (int i = 0; i < safe_num; i++) {
                volatile png_byte red = palette[i].red;
                volatile png_byte green = palette[i].green;
                volatile png_byte blue = palette[i].blue;
                (void)red; (void)green; (void)blue;
                
                if (i % 13 == 0) {
                    png_color modified = palette[i];
                    modified.red = (modified.red + 1) % 256;
                    modified.green = (modified.green + 2) % 256;
                    modified.blue = (modified.blue + 3) % 256;
                }
            }
            
            if (num_palette > 1) {
                png_color first = palette[0];
                png_color last = palette[num_palette - 1];
                
                volatile int color_diff = abs(first.red - last.red) + 
                                        abs(first.green - last.green) + 
                                        abs(first.blue - last.blue);
                (void)color_diff;
            }
            
            int duplicate_count = 0;
            for (int i = 0; i < safe_num - 1; i++) {
                for (int j = i + 1; j < safe_num && j < i + 10; j++) {
                    if (palette[i].red == palette[j].red &&
                        palette[i].green == palette[j].green &&
                        palette[i].blue == palette[j].blue) {
                        duplicate_count++;
                    }
                }
            }
            
            if (safe_num >= 16) {
                volatile png_byte corner_colors[4][3] = {
                    {palette[0].red, palette[0].green, palette[0].blue},
                    {palette[15].red, palette[15].green, palette[15].blue},
                    {palette[safe_num/2].red, palette[safe_num/2].green, palette[safe_num/2].blue},
                    {palette[safe_num-1].red, palette[safe_num-1].green, palette[safe_num-1].blue}
                };
                (void)corner_colors;
            }
            
            png_uint_32 valid_flags = png_get_valid(png_ptr, info_ptr, PNG_INFO_PLTE);
            if (valid_flags) {
                result = png_get_PLTE(png_ptr, info_ptr, &palette, &num_palette);
                
                if (result && num_palette != safe_num) {
                    volatile int size_mismatch = 1;
                    (void)size_mismatch;
                }
            }
        }
        
        png_colorp palette2 = NULL;
        int num_palette2 = 0;
        png_uint_32 result2 = png_get_PLTE(png_ptr, info_ptr, &palette2, &num_palette2);
        
        if (result != result2 || num_palette != num_palette2) {
            volatile int consistency_error = 1;
            (void)consistency_error;
        }
        
        if (result && result2 && palette && palette2 && num_palette > 0) {
            int min_size = (num_palette < num_palette2) ? num_palette : num_palette2;
            for (int i = 0; i < min_size && i < 32; i++) {
                if (palette[i].red != palette2[i].red ||
                    palette[i].green != palette2[i].green ||
                    palette[i].blue != palette2[i].blue) {
                    volatile int pointer_inconsistency = 1;
                    (void)pointer_inconsistency;
                }
            }
        }
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}