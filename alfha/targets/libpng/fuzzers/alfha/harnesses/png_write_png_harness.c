#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <stdint.h>

#include "png.h"

struct write_context {
    uint8_t *buffer;
    size_t size;
    size_t offset;
};

static void png_write_data_callback(png_structp png_ptr, png_bytep data, png_size_t length) {
    struct write_context *ctx = (struct write_context*)png_get_io_ptr(png_ptr);
    
    if (ctx->offset + length > ctx->size) {
        return;
    }
    
    memcpy(ctx->buffer + ctx->offset, data, length);
    ctx->offset += length;
}

static void png_flush_callback(png_structp png_ptr) {
    (void)png_ptr;
}

int png_write_png_fuzzer(const uint8_t *data, size_t size) {
    if (size < 30) {
        return 0;
    }

    png_structp png_ptr = NULL;
    png_infop info_ptr = NULL;
    png_color *palette = NULL;
    png_text *text_ptr = NULL;
    uint8_t *output_buffer = malloc(65536);
    if (!output_buffer) return 0;
    struct write_context ctx = {output_buffer, 65536, 0};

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
        if (palette) free(palette);
        if (text_ptr) {
            if (text_ptr->key) free((void*)text_ptr->key);
            if (text_ptr->text) free((void*)text_ptr->text);
            free(text_ptr);
        }
        png_destroy_write_struct(&png_ptr, &info_ptr);
        free(output_buffer);
        return 0;
    }
    png_set_write_fn(png_ptr, &ctx, png_write_data_callback, png_flush_callback);

    png_uint_32 width = ((data[0] << 8) | data[1]) % 1024 + 1;
    png_uint_32 height = ((data[2] << 8) | data[3]) % 1024 + 1;
    
    int bit_depth_values[] = {1, 2, 4, 8, 16};
    int bit_depth = bit_depth_values[data[4] % 5];
    int color_type_values[] = {0, 2, 3, 4, 6};
    int color_type = color_type_values[data[5] % 5];
    
    if (color_type == 3 && bit_depth == 16) bit_depth = 8;
    if ((color_type == 2 || color_type == 4 || color_type == 6) && bit_depth < 8) bit_depth = 8;

    png_set_IHDR(png_ptr, info_ptr, width, height, bit_depth, color_type,
                 PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT, PNG_FILTER_TYPE_DEFAULT);

    size_t offset = 6;
    
    if (color_type == PNG_COLOR_TYPE_PALETTE && offset + 1 < size) {
        int num_palette = (data[offset] % 256) + 1;
        offset++;
        
        palette = (png_color*)malloc(num_palette * sizeof(png_color));
        if (palette) {
            for (int i = 0; i < num_palette; i++) {
                palette[i].red = (offset < size) ? data[offset++] : (i * 3) % 256;
                palette[i].green = (offset < size) ? data[offset++] : (i * 3 + 1) % 256;
                palette[i].blue = (offset < size) ? data[offset++] : (i * 3 + 2) % 256;
            }
            png_set_PLTE(png_ptr, info_ptr, palette, num_palette);
        }
    }
    
    if (offset + 5 < size) {
        text_ptr = (png_text*)malloc(sizeof(png_text));
        if (text_ptr) {
            memset(text_ptr, 0, sizeof(png_text));
            
            size_t key_len = (data[offset] % 20) + 5;
            offset++;
            char *key = malloc(key_len + 1);
            if (key) {
                for (size_t i = 0; i < key_len && offset < size; i++) {
                    key[i] = ((data[offset++] % 94) + 33);
                }
                key[key_len] = '\0';
                
                size_t text_len = (data[offset] % 100) + 5;
                offset++;
                char *text_data = malloc(text_len + 1);
                if (text_data) {
                    for (size_t i = 0; i < text_len && offset < size; i++) {
                        text_data[i] = ((data[offset++] % 94) + 33);
                    }
                    text_data[text_len] = '\0';
                    
                    text_ptr->key = key;
                    text_ptr->text = text_data;
                    text_ptr->text_length = text_len;
                    text_ptr->compression = (offset < size && (data[offset] & 1)) ? 
                        PNG_TEXT_COMPRESSION_zTXt : PNG_TEXT_COMPRESSION_NONE;
                    offset++;
                    
                    png_set_text(png_ptr, info_ptr, text_ptr, 1);
                } else {
                    free(key);
                    free(text_ptr);
                    text_ptr = NULL;
                }
            } else {
                free(text_ptr);
                text_ptr = NULL;
            }
        }
    }

    int transforms = 0;
    if (offset < size) {
        if (data[offset] & 0x01) transforms |= PNG_TRANSFORM_STRIP_16;
        if (data[offset] & 0x02) transforms |= PNG_TRANSFORM_STRIP_ALPHA;
        if (data[offset] & 0x04) transforms |= PNG_TRANSFORM_PACKING;
        if (data[offset] & 0x08) transforms |= PNG_TRANSFORM_PACKSWAP;
        if (data[offset] & 0x10) transforms |= PNG_TRANSFORM_INVERT_MONO;
        if (data[offset] & 0x20) transforms |= PNG_TRANSFORM_SHIFT;
        if (data[offset] & 0x40) transforms |= PNG_TRANSFORM_BGR;
        if (data[offset] & 0x80) transforms |= PNG_TRANSFORM_SWAP_ALPHA;
        offset++;
    }
    
    png_bytep *row_pointers = NULL;
    if (offset < size) {
        png_byte channels;
        switch (color_type) {
            case PNG_COLOR_TYPE_GRAY: channels = 1; break;
            case PNG_COLOR_TYPE_RGB: channels = 3; break;
            case PNG_COLOR_TYPE_PALETTE: channels = 1; break;
            case PNG_COLOR_TYPE_GRAY_ALPHA: channels = 2; break;
            case PNG_COLOR_TYPE_RGB_ALPHA: channels = 4; break;
            default: channels = 3; break;
        }
        
        size_t bytes_per_pixel = channels * ((bit_depth == 16) ? 2 : 1);
        size_t rowbytes = width * bytes_per_pixel;
        
        if (rowbytes > 0 && rowbytes <= 8192 && height <= 1024) {
            row_pointers = (png_bytep*)malloc(sizeof(png_bytep) * height);
            if (row_pointers) {
                for (png_uint_32 y = 0; y < height; y++) {
                    row_pointers[y] = (png_bytep)malloc(rowbytes);
                    if (row_pointers[y]) {
                        for (size_t x = 0; x < rowbytes; x++) {
                            if (offset < size) {
                                row_pointers[y][x] = data[offset++];
                            } else {
                                row_pointers[y][x] = (x + y) % 256;
                            }
                        }
                    } else {
                        for (png_uint_32 i = 0; i < y; i++) {
                            free(row_pointers[i]);
                        }
                        free(row_pointers);
                        row_pointers = NULL;
                        break;
                    }
                }
                
                if (row_pointers) {
                    png_set_rows(png_ptr, info_ptr, row_pointers);
                }
            }
        }
    }

    // Only call png_write_png if we have valid rows set
    if (row_pointers && height > 0) {
        png_write_png(png_ptr, info_ptr, transforms, NULL);
    } else {
        // Write header only if no image data
        png_write_info(png_ptr, info_ptr);
        png_write_end(png_ptr, NULL);
    }

    if (row_pointers) {
        for (png_uint_32 y = 0; y < height; y++) {
            if (row_pointers[y]) free(row_pointers[y]);
        }
        free(row_pointers);
    }
    
    if (palette) free(palette);
    if (text_ptr) {
        if (text_ptr->key) free((void*)text_ptr->key);
        if (text_ptr->text) free((void*)text_ptr->text);
        free(text_ptr);
    }

    png_destroy_write_struct(&png_ptr, &info_ptr);
    free(output_buffer);
    return 0;
}