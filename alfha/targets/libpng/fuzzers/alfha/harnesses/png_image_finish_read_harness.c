#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "png.h"

int png_image_finish_read_fuzzer(const uint8_t *data, size_t size) {
    if (size < 20) {
        return 0;
    }

    png_image image;
    memset(&image, 0, sizeof(image));
    image.version = PNG_IMAGE_VERSION;

    size_t png_data_size = size - 10;
    const uint8_t *png_data = data + 10;

    if (!png_image_begin_read_from_memory(&image, png_data, png_data_size)) {
        return 0;
    }

    if (image.width == 0 || image.height == 0 || 
        image.width > 2048 || image.height > 2048) {
        png_image_free(&image);
        return 0;
    }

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
    
    png_uint_32 format = format_flags[data[0] % 8];
    
    if (data[1] & 0x01) format |= PNG_FORMAT_FLAG_LINEAR;
    if (data[1] & 0x02) format |= PNG_FORMAT_FLAG_COLORMAP;
    
    image.format = format;

    size_t buffer_size = PNG_IMAGE_SIZE(image);
    if (buffer_size == 0 || buffer_size > 32 * 1024 * 1024) {
        png_image_free(&image);
        return 0;
    }

    void *buffer = malloc(buffer_size);
    if (!buffer) {
        png_image_free(&image);
        return 0;
    }

    png_color background_color;
    png_color *background = NULL;
    
    if (data[2] & 0x01) {
        background_color.red = data[3];
        background_color.green = data[4];
        background_color.blue = data[5];
        background = &background_color;
    }

    png_int_32 row_stride = 0;
    if (data[6] & 0x01) {
        row_stride = (data[7] << 8) | data[8];
        if (row_stride < 0) row_stride = -row_stride;
        row_stride = row_stride % (int)(PNG_IMAGE_ROW_STRIDE(image) * 2);
    }

    void *colormap = NULL;
    if ((format & PNG_FORMAT_FLAG_COLORMAP) && (data[9] & 0x01)) {
        size_t colormap_size = PNG_IMAGE_COLORMAP_SIZE(image);
        if (colormap_size > 0 && colormap_size <= 4096) {
            colormap = malloc(colormap_size);
            if (colormap) {
                memset(colormap, 0x80, colormap_size);
            }
        }
    }

    int result = png_image_finish_read(&image, background, buffer, row_stride, colormap);
    
    if (result) {
        volatile uint8_t *buf = (volatile uint8_t*)buffer;
        size_t check_size = (buffer_size < 1024) ? buffer_size : 1024;
        for (size_t i = 0; i < check_size; i += 16) {
            volatile uint8_t pixel = buf[i];
            (void)pixel;
        }
    }

    free(buffer);
    if (colormap) free(colormap);
    png_image_free(&image);
    
    return 0;
}