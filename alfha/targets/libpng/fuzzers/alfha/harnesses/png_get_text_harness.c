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

int png_get_text_fuzzer(const uint8_t *data, size_t size) {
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

    png_textp text_ptr = NULL;
    int num_text = 0;
    
    int text_count = png_get_text(png_ptr, info_ptr, &text_ptr, &num_text);
    
    if (text_count > 0 && text_ptr && num_text > 0) {
        int safe_count = (num_text > 32) ? 32 : num_text;
        
        for (int i = 0; i < safe_count; i++) {
            if (text_ptr[i].key) {
                size_t key_len = strlen(text_ptr[i].key);
                
                if (key_len > 0 && key_len <= 79) {
                    volatile char first_char = text_ptr[i].key[0];
                    volatile char last_char = text_ptr[i].key[key_len - 1];
                    (void)first_char; (void)last_char;
                    
                    for (size_t j = 0; j < key_len && j < 16; j++) {
                        if (text_ptr[i].key[j] < 32 || text_ptr[i].key[j] > 126) {
                            volatile int invalid_char = 1;
                            (void)invalid_char;
                        }
                    }
                } else {
                    volatile int key_length_violation = 1;
                    (void)key_length_violation;
                }
            }
            
            if (text_ptr[i].text && text_ptr[i].text_length > 0) {
                size_t reported_len = text_ptr[i].text_length;
                size_t actual_len = strlen(text_ptr[i].text);
                
                if (reported_len != actual_len) {
                    volatile int length_mismatch = 1;
                    (void)length_mismatch;
                }
                
                size_t safe_len = (reported_len < 1024) ? reported_len : 1024;
                for (size_t j = 0; j < safe_len && j < actual_len; j++) {
                    volatile char text_char = text_ptr[i].text[j];
                    (void)text_char;
                    
                    if (j % 37 == 0 && text_ptr[i].text[j] == '\0') {
                        volatile int unexpected_null = 1;
                        (void)unexpected_null;
                    }
                }
            }
            
            if (text_ptr[i].compression >= PNG_TEXT_COMPRESSION_NONE && 
                text_ptr[i].compression <= PNG_TEXT_COMPRESSION_zTXt) {
                
                if (text_ptr[i].compression != PNG_TEXT_COMPRESSION_NONE &&
                    text_ptr[i].text_length < 10) {
                    volatile int compression_inefficient = 1;
                    (void)compression_inefficient;
                }
            } else {
                volatile int invalid_compression = 1;
                (void)invalid_compression;
            }
            
            if (text_ptr[i].lang) {
                size_t lang_len = strlen(text_ptr[i].lang);
                if (lang_len > 1024) {
                    volatile int lang_too_long = 1;
                    (void)lang_too_long;
                }
            }
            
            if (text_ptr[i].lang_key) {
                size_t lang_key_len = strlen(text_ptr[i].lang_key);
                if (lang_key_len > 1024) {
                    volatile int lang_key_too_long = 1;
                    (void)lang_key_too_long;
                }
            }
        }
        
        png_textp text_ptr2 = NULL;
        int num_text2 = 0;
        int text_count2 = png_get_text(png_ptr, info_ptr, &text_ptr2, &num_text2);
        
        if (text_count != text_count2 || num_text != num_text2) {
            volatile int count_inconsistency = 1;
            (void)count_inconsistency;
        }
        
        if (text_ptr != text_ptr2) {
            volatile int pointer_inconsistency = 1;
            (void)pointer_inconsistency;
        }
        
        if (text_count > 1 && text_ptr) {
            for (int i = 0; i < safe_count - 1; i++) {
                for (int j = i + 1; j < safe_count; j++) {
                    if (text_ptr[i].key && text_ptr[j].key &&
                        strcmp(text_ptr[i].key, text_ptr[j].key) == 0) {
                        volatile int duplicate_key = 1;
                        (void)duplicate_key;
                    }
                }
            }
        }
    }
    
    if (text_count == 0) {
        png_textp dummy_text = NULL;
        int dummy_count = 0;
        int retry_count = png_get_text(png_ptr, info_ptr, &dummy_text, &dummy_count);
        
        if (retry_count != 0 || dummy_text != NULL || dummy_count != 0) {
            volatile int zero_count_inconsistency = 1;
            (void)zero_count_inconsistency;
        }
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    return 0;
}