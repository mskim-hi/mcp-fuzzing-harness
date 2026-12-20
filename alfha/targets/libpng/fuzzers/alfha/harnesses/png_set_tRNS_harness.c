#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

int png_set_tRNS_fuzzer(const uint8_t *data, size_t size) {
    if (size < 10) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_byte *trans_alpha = NULL;
    png_color *palette = NULL;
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
        if (trans_alpha) free(trans_alpha);
        if (palette) free(palette);
        png_destroy_write_struct(&png_ptr, &info_ptr);
        return 0;
    }


    int color_type_values[] = {0, 2, 3, 4, 6};
    int color_type = color_type_values[data[0] % 5];
    int bit_depth_values[] = {1, 2, 4, 8, 16};
    int bit_depth = bit_depth_values[data[1] % 5];
    
    if (color_type == 3 && bit_depth == 16) bit_depth = 8;
    if ((color_type == 2 || color_type == 4 || color_type == 6) && bit_depth < 8) bit_depth = 8;

    png_set_IHDR(png_ptr, info_ptr, 100, 100, bit_depth, color_type,
                 PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);

    size_t offset = 2;

    if (color_type == PNG_COLOR_TYPE_PALETTE) {
        int num_palette = (data[offset] % 256) + 1;
        offset++;
        
        palette = (png_color*)malloc(num_palette * sizeof(png_color));
        if (!palette) {
            png_destroy_write_struct(&png_ptr, &info_ptr);
            return 0;
        }
        
        for (int i = 0; i < num_palette; i++) {
            palette[i].red = (offset < size) ? data[offset++] : (i * 3) % 256;
            palette[i].green = (offset < size) ? data[offset++] : (i * 3 + 1) % 256;
            palette[i].blue = (offset < size) ? data[offset++] : (i * 3 + 2) % 256;
        }
        png_set_PLTE(png_ptr, info_ptr, palette, num_palette);
        
        if (offset < size) {
            int num_trans = (data[offset] % num_palette) + 1;
            offset++;
            
            trans_alpha = (png_byte*)malloc(num_trans);
            if (trans_alpha) {
                for (int i = 0; i < num_trans; i++) {
                    trans_alpha[i] = (offset < size) ? data[offset++] : (255 - i * 10) % 256;
                }
                png_set_tRNS(png_ptr, info_ptr, trans_alpha, num_trans, NULL);
            }
        }
        
    } else if (color_type == PNG_COLOR_TYPE_GRAY || 
               color_type == PNG_COLOR_TYPE_RGB) {
        
        png_color_16 trans_color;
        memset(&trans_color, 0, sizeof(trans_color));
        
        if (color_type == PNG_COLOR_TYPE_GRAY) {
            if (offset + 1 < size) {
                trans_color.gray = (data[offset] << 8) | data[offset + 1];
                offset += 2;
            } else {
                trans_color.gray = 0x8000;
            }
        } else {
            if (offset + 5 < size) {
                trans_color.red = (data[offset] << 8) | data[offset + 1];
                trans_color.green = (data[offset + 2] << 8) | data[offset + 3];
                trans_color.blue = (data[offset + 4] << 8) | data[offset + 5];
                offset += 6;
            } else {
                trans_color.red = 0x8000;
                trans_color.green = 0x4000;
                trans_color.blue = 0x2000;
            }
        }
        
        png_set_tRNS(png_ptr, info_ptr, NULL, 0, &trans_color);
    }

    png_bytep check_trans;
    int check_num_trans;
    png_color_16p check_trans_color;
    if (png_get_tRNS(png_ptr, info_ptr, &check_trans, &check_num_trans, &check_trans_color)) {
        if (color_type == PNG_COLOR_TYPE_PALETTE && check_trans && check_num_trans > 0) {
            for (int i = 0; i < check_num_trans; i++) {
                volatile png_byte alpha = check_trans[i];
                (void)alpha;
            }
        } else if (check_trans_color) {
            volatile png_uint_16 gray = check_trans_color->gray;
            volatile png_uint_16 red = check_trans_color->red;
            volatile png_uint_16 green = check_trans_color->green;
            volatile png_uint_16 blue = check_trans_color->blue;
            (void)gray; (void)red; (void)green; (void)blue;
        }
    }

    if (trans_alpha) free(trans_alpha);
    if (palette) free(palette);
    png_destroy_write_struct(&png_ptr, &info_ptr);
    return 0;
}