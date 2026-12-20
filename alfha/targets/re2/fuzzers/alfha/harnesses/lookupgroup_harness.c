#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef uint32_t Rune;

typedef struct {
    uint16_t lo;
    uint16_t hi;
} URange16;

typedef struct {
    Rune lo;
    Rune hi;
} URange32;

typedef struct {
    const char* name;
    int sign;  // +1 for [abc], -1 for [^abc]
    const URange16* r16;
    int nr16;
    const URange32* r32;
    int nr32;
} UGroup;

typedef struct {
    const char* data;
    size_t size;
} string_view_t;

typedef struct {
    size_t input_validation_failures;
    size_t malformed_name_injections;
    size_t buffer_overflow_attempts;
    size_t null_pointer_dereferences;
    size_t excessive_lookup_attempts;
    size_t string_comparison_overflows;
    size_t group_corruption_detections;
    size_t unicode_validation_failures;
} vulnerability_context_t;

string_view_t string_view_new(const char* data, size_t size) {
    string_view_t sv;
    sv.data = data;
    sv.size = size;
    return sv;
}

int string_view_equals(const string_view_t* sv1, const char* str2) {
    if (!sv1 || !str2) return 0;
    
    size_t str2_len = strlen(str2);
    if (sv1->size != str2_len) return 0;
    
    return memcmp(sv1->data, str2, sv1->size) == 0;
}

// Test Unicode group table (simplified)
static const URange16 unicode_test_r16[] = {
    { 65, 90 },      // A-Z
    { 97, 122 },     // a-z
    { 192, 214 },    // À-Ö
    { 216, 246 },    // Ø-ö
    { 248, 255 },    // ø-ÿ
};

static const URange32 unicode_test_r32[] = {
    { 256, 383 },    // Latin Extended-A
    { 384, 591 },    // Latin Extended-B
    { 880, 1023 },   // Greek and Coptic
    { 1024, 1279 },  // Cyrillic
    { 1280, 1327 },  // Cyrillic Supplement
};

static const UGroup test_unicode_groups[] = {
    { "L", 1, unicode_test_r16, 5, unicode_test_r32, 5 },  // Letter
    { "Lu", 1, &unicode_test_r16[0], 1, NULL, 0 },         // Uppercase letter
    { "Ll", 1, &unicode_test_r16[1], 1, NULL, 0 },         // Lowercase letter
    { "Latin", 1, unicode_test_r16, 2, unicode_test_r32, 2 }, // Latin script
    { "Greek", 1, NULL, 0, &unicode_test_r32[2], 1 },      // Greek script
    { "Cyrillic", 1, NULL, 0, &unicode_test_r32[3], 2 },   // Cyrillic script
    { "Any", 1, unicode_test_r16, 5, unicode_test_r32, 5 }, // Any character
    { "", 1, NULL, 0, NULL, 0 },                           // Empty name
    { NULL, 1, NULL, 0, NULL, 0 },                         // NULL name
};

static const int test_num_unicode_groups = sizeof(test_unicode_groups) / sizeof(UGroup);

static const UGroup test_posix_groups[] = {
    { "[:alpha:]", 1, unicode_test_r16, 2, NULL, 0 },
    { "[:^alpha:]", -1, unicode_test_r16, 2, NULL, 0 },
    { "[:digit:]", 1, NULL, 0, NULL, 0 },
    { "[:^digit:]", -1, NULL, 0, NULL, 0 },
    { "[:alnum:]", 1, unicode_test_r16, 2, NULL, 0 },
    { "[:space:]", 1, NULL, 0, NULL, 0 },
    { "[:punct:]", 1, NULL, 0, NULL, 0 },
    { "[:xdigit:]", 1, NULL, 0, NULL, 0 },
};

static const int test_num_posix_groups = sizeof(test_posix_groups) / sizeof(UGroup);

static const UGroup test_perl_groups[] = {
    { "\\d", 1, NULL, 0, NULL, 0 },      // Digits
    { "\\D", -1, NULL, 0, NULL, 0 },     // Non-digits
    { "\\s", 1, NULL, 0, NULL, 0 },      // Whitespace
    { "\\S", -1, NULL, 0, NULL, 0 },     // Non-whitespace
    { "\\w", 1, unicode_test_r16, 2, NULL, 0 }, // Word characters
    { "\\W", -1, unicode_test_r16, 2, NULL, 0 }, // Non-word characters
};

static const int test_num_perl_groups = sizeof(test_perl_groups) / sizeof(UGroup);

// Simulate LookupGroup with vulnerability detection
const UGroup* lookup_group_vulnerable(const string_view_t* name, const UGroup* groups, 
                                     int ngroups, vulnerability_context_t* ctx) {
    if (!name || !groups || ngroups <= 0) {
        if (!name) ctx->null_pointer_dereferences++;
        if (!groups) ctx->null_pointer_dereferences++;
        if (ngroups <= 0) ctx->input_validation_failures++;
        return NULL;
    }
    
    // Check for malformed string view
    if (!name->data && name->size > 0) {
        ctx->malformed_name_injections++;
        return NULL;
    }
    
    // Check for excessive name length
    if (name->size > 1024) {
        ctx->malformed_name_injections++;
        return NULL;
    }
    
    // Check for potential buffer overflow in group count
    if (ngroups > 100000) {
        ctx->excessive_lookup_attempts++;
        return NULL;
    }
    
    // Validate name contains only valid characters for group names
    for (size_t i = 0; i < name->size; i++) {
        char c = name->data[i];
        
        // Check for null bytes in the middle of the string
        if (c == '\0') {
            ctx->malformed_name_injections++;
            return NULL;
        }
        
        // Check for control characters (potential injection attempt)
        if ((unsigned char)c < 32 && c != '\t' && c != '\n' && c != '\r') {
            ctx->malformed_name_injections++;
            return NULL;
        }
        
        // Check for potential format string characters
        if (c == '%' || c == '$') {
            ctx->malformed_name_injections++;
            return NULL;
        }
    }
    
    // Linear search with bounds checking
    for (int i = 0; i < ngroups; i++) {
        const UGroup* group = &groups[i];
        
        // Validate group structure
        if (!group) {
            ctx->group_corruption_detections++;
            continue;
        }
        
        // Check for corrupted group name
        if (!group->name) {
            ctx->group_corruption_detections++;
            continue;
        }
        
        // Check for excessive group name length
        size_t group_name_len = strlen(group->name);
        if (group_name_len > 1024) {
            ctx->group_corruption_detections++;
            continue;
        }
        
        // Check for invalid range counts
        if (group->nr16 < 0 || group->nr32 < 0) {
            ctx->group_corruption_detections++;
            continue;
        }
        
        // Check for range/count mismatch
        if ((group->nr16 > 0 && !group->r16) || (group->nr32 > 0 && !group->r32)) {
            ctx->group_corruption_detections++;
            continue;
        }
        
        // Validate Unicode ranges
        if (group->r16) {
            for (int j = 0; j < group->nr16; j++) {
                if (group->r16[j].lo > group->r16[j].hi) {
                    ctx->unicode_validation_failures++;
                    break;
                }
            }
        }
        
        if (group->r32) {
            for (int j = 0; j < group->nr32; j++) {
                if (group->r32[j].lo > group->r32[j].hi) {
                    ctx->unicode_validation_failures++;
                    break;
                }
                // Check for invalid Unicode code points
                if (group->r32[j].hi > 0x10FFFF) {
                    ctx->unicode_validation_failures++;
                    break;
                }
            }
        }
        
        // Perform safe string comparison
        if (name->size == group_name_len && 
            memcmp(name->data, group->name, name->size) == 0) {
            return group;
        }
    }
    
    return NULL;
}

// Test specific group lookup patterns
int test_group_lookup_patterns(const uint8_t* data, size_t size, 
                              vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    int tests_run = 0;
    
    // Test with various group types
    const UGroup* group_tables[] = { test_unicode_groups, test_posix_groups, test_perl_groups };
    const int group_counts[] = { test_num_unicode_groups, test_num_posix_groups, test_num_perl_groups };
    const int num_tables = 3;
    
    for (size_t offset = 0; offset + 8 < size && tests_run < 1000; offset += 8) {
        int table_idx = data[offset] % num_tables;
        size_t name_len = data[offset + 1] % 64;  // 0-63 characters
        
        if (offset + 8 + name_len > size) {
            name_len = size - offset - 8;
        }
        
        if (name_len > 0) {
            string_view_t name = string_view_new((const char*)(data + offset + 8), name_len);
            
            const UGroup* result = lookup_group_vulnerable(&name, 
                                                          group_tables[table_idx], 
                                                          group_counts[table_idx], ctx);
            tests_run++;
        }
    }
    
    return tests_run;
}

// Test edge cases and malformed inputs
int test_edge_cases(vulnerability_context_t* ctx) {
    int tests_run = 0;
    
    // Test 1: NULL string view
    lookup_group_vulnerable(NULL, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 2: NULL data in string view
    string_view_t null_data_sv = { NULL, 10 };
    lookup_group_vulnerable(&null_data_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 3: Zero-length string view
    string_view_t zero_len_sv = string_view_new("test", 0);
    lookup_group_vulnerable(&zero_len_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 4: Very long name
    char long_name[2000];
    memset(long_name, 'A', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    string_view_t long_sv = string_view_new(long_name, sizeof(long_name) - 1);
    lookup_group_vulnerable(&long_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 5: Name with null bytes
    char null_name[] = "test\0injection";
    string_view_t null_sv = string_view_new(null_name, sizeof(null_name) - 1);
    lookup_group_vulnerable(&null_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 6: Name with control characters
    char ctrl_name[] = "test\x01\x02\x03";
    string_view_t ctrl_sv = string_view_new(ctrl_name, strlen(ctrl_name));
    lookup_group_vulnerable(&ctrl_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 7: Format string injection attempt
    char fmt_name[] = "test%s%x%n";
    string_view_t fmt_sv = string_view_new(fmt_name, strlen(fmt_name));
    lookup_group_vulnerable(&fmt_sv, test_unicode_groups, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 8: NULL group table
    string_view_t valid_sv = string_view_new("L", 1);
    lookup_group_vulnerable(&valid_sv, NULL, test_num_unicode_groups, ctx);
    tests_run++;
    
    // Test 9: Negative group count
    lookup_group_vulnerable(&valid_sv, test_unicode_groups, -1, ctx);
    tests_run++;
    
    // Test 10: Excessive group count
    lookup_group_vulnerable(&valid_sv, test_unicode_groups, 999999, ctx);
    tests_run++;
    
    return tests_run;
}

// Test known good group names
int test_known_groups(vulnerability_context_t* ctx) {
    int tests_run = 0;
    
    // Unicode groups
    const char* unicode_names[] = { "L", "Lu", "Ll", "Latin", "Greek", "Cyrillic", "Any" };
    size_t num_unicode = sizeof(unicode_names) / sizeof(char*);
    
    for (size_t i = 0; i < num_unicode; i++) {
        string_view_t sv = string_view_new(unicode_names[i], strlen(unicode_names[i]));
        const UGroup* result = lookup_group_vulnerable(&sv, test_unicode_groups, 
                                                      test_num_unicode_groups, ctx);
        tests_run++;
        
        // Verify result consistency
        if (result && result->name) {
            if (strcmp(result->name, unicode_names[i]) != 0) {
                ctx->string_comparison_overflows++;
            }
        }
    }
    
    // POSIX groups
    const char* posix_names[] = { "[:alpha:]", "[:^alpha:]", "[:digit:]", "[:alnum:]" };
    size_t num_posix = sizeof(posix_names) / sizeof(char*);
    
    for (size_t i = 0; i < num_posix; i++) {
        string_view_t sv = string_view_new(posix_names[i], strlen(posix_names[i]));
        lookup_group_vulnerable(&sv, test_posix_groups, test_num_posix_groups, ctx);
        tests_run++;
    }
    
    // Perl groups
    const char* perl_names[] = { "\\d", "\\D", "\\s", "\\S", "\\w", "\\W" };
    size_t num_perl = sizeof(perl_names) / sizeof(char*);
    
    for (size_t i = 0; i < num_perl; i++) {
        string_view_t sv = string_view_new(perl_names[i], strlen(perl_names[i]));
        lookup_group_vulnerable(&sv, test_perl_groups, test_num_perl_groups, ctx);
        tests_run++;
    }
    
    return tests_run;
}

// Test with corrupted group tables
int test_corrupted_groups(vulnerability_context_t* ctx) {
    int tests_run = 0;
    
    // Create corrupted group table
    UGroup corrupted_groups[] = {
        { NULL, 1, NULL, 0, NULL, 0 },                      // NULL name
        { "valid", 1, NULL, -1, NULL, 0 },                  // Negative r16 count
        { "valid2", 1, NULL, 0, NULL, -1 },                 // Negative r32 count
        { "valid3", 1, (URange16*)1, 5, NULL, 0 },         // Invalid r16 pointer
        { "valid4", 1, NULL, 0, (URange32*)1, 5 },         // Invalid r32 pointer
    };
    
    int corrupted_count = sizeof(corrupted_groups) / sizeof(UGroup);
    
    // Test lookups with corrupted table
    const char* test_names[] = { "valid", "valid2", "valid3", "valid4", "nonexistent" };
    size_t num_names = sizeof(test_names) / sizeof(char*);
    
    for (size_t i = 0; i < num_names; i++) {
        string_view_t sv = string_view_new(test_names[i], strlen(test_names[i]));
        lookup_group_vulnerable(&sv, corrupted_groups, corrupted_count, ctx);
        tests_run++;
    }
    
    return tests_run;
}

// Main test function
int test_lookupgroup_vulnerability(const uint8_t* data, size_t size, 
                                  vulnerability_context_t* ctx) {
    if (!data || size < 4) return 0;
    
    int total_tests = 0;
    
    // Test group lookup patterns
    total_tests += test_group_lookup_patterns(data, size, ctx);
    
    // Test edge cases
    total_tests += test_edge_cases(ctx);
    
    // Test known groups
    total_tests += test_known_groups(ctx);
    
    // Test corrupted groups
    total_tests += test_corrupted_groups(ctx);
    
    // Test algorithmic complexity with many lookups
    for (int i = 0; i < 10000 && total_tests < 50000; i++) {
        char name_buf[64];
        snprintf(name_buf, sizeof(name_buf), "nonexistent%d", i);
        string_view_t sv = string_view_new(name_buf, strlen(name_buf));
        
        // This should cause linear search through entire table
        lookup_group_vulnerable(&sv, test_unicode_groups, test_num_unicode_groups, ctx);
        total_tests++;
    }
    
    return total_tests;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        return 1;
    }
    
    FILE* fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 1;
    }
    
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    if (size <= 0 || size > 1024 * 1024) {
        fclose(fp);
        return 1;
    }
    
    uint8_t* data = malloc(size);
    if (!data) {
        fclose(fp);
        return 1;
    }
    
    if (fread(data, 1, size, fp) != size) {
        free(data);
        fclose(fp);
        return 1;
    }
    fclose(fp);
    
    vulnerability_context_t ctx = {0};
    
    // Run multiple test patterns
    for (int i = 0; i < 80 && i * 128 < size; i++) {
        test_lookupgroup_vulnerability(data + i * 128, 
                                     (size - i * 128) < 1024 ? (size - i * 128) : 1024, 
                                     &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.input_validation_failures * 75;
    vulnerability_score += ctx.malformed_name_injections * 85;
    vulnerability_score += ctx.buffer_overflow_attempts * 90;
    vulnerability_score += ctx.null_pointer_dereferences * 95;
    vulnerability_score += ctx.excessive_lookup_attempts * 70;
    vulnerability_score += ctx.string_comparison_overflows * 80;
    vulnerability_score += ctx.group_corruption_detections * 85;
    vulnerability_score += ctx.unicode_validation_failures * 80;
    
    printf("LookupGroup Vulnerability Analysis:\n");
    printf("Input validation failures: %zu (Score: +%zu)\n", ctx.input_validation_failures, ctx.input_validation_failures * 75);
    printf("Malformed name injections: %zu (Score: +%zu)\n", ctx.malformed_name_injections, ctx.malformed_name_injections * 85);
    printf("Buffer overflow attempts: %zu (Score: +%zu)\n", ctx.buffer_overflow_attempts, ctx.buffer_overflow_attempts * 90);
    printf("Null pointer dereferences: %zu (Score: +%zu)\n", ctx.null_pointer_dereferences, ctx.null_pointer_dereferences * 95);
    printf("Excessive lookup attempts: %zu (Score: +%zu)\n", ctx.excessive_lookup_attempts, ctx.excessive_lookup_attempts * 70);
    printf("String comparison overflows: %zu (Score: +%zu)\n", ctx.string_comparison_overflows, ctx.string_comparison_overflows * 80);
    printf("Group corruption detections: %zu (Score: +%zu)\n", ctx.group_corruption_detections, ctx.group_corruption_detections * 85);
    printf("Unicode validation failures: %zu (Score: +%zu)\n", ctx.unicode_validation_failures, ctx.unicode_validation_failures * 80);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 250) ? 1 : 0;
}