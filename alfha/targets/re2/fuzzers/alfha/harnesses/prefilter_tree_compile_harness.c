#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    PREFILTER_ALL = 0,
    PREFILTER_NONE,
    PREFILTER_ATOM,
    PREFILTER_AND,
    PREFILTER_OR
} prefilter_op_t;

typedef struct prefilter_t prefilter_t;

typedef struct {
    prefilter_t** subs;
    size_t sub_count;
    size_t sub_capacity;
} prefilter_subs_t;

struct prefilter_t {
    prefilter_op_t op;
    char* atom;
    size_t atom_len;
    prefilter_subs_t* subs;
    int unique_id;
    int level;
};

typedef struct {
    int propagate_up_at_count;
    int* parents;
    size_t parent_count;
    size_t parent_capacity;
    int* regexps;
    size_t regexp_count;
    size_t regexp_capacity;
} tree_entry_t;

typedef struct {
    prefilter_t** prefilter_vec;
    size_t prefilter_count;
    size_t prefilter_capacity;
    tree_entry_t* entries;
    size_t entry_count;
    size_t entry_capacity;
    int* unfiltered;
    size_t unfiltered_count;
    size_t unfiltered_capacity;
    int* atom_index_to_id;
    size_t atom_mapping_count;
    size_t atom_mapping_capacity;
    char** atom_strings;
    size_t atom_string_count;
    size_t atom_string_capacity;
    int compiled;
    int min_atom_len;
} prefilter_tree_t;

typedef struct {
    prefilter_t** hash_table;
    size_t table_size;
    size_t node_count;
} node_set_t;

typedef struct {
    size_t memory_exhaustion_attempts;
    size_t node_explosion_detections;
    size_t hash_collision_overflows;
    size_t topological_sort_failures;
    size_t entry_allocation_failures;
    size_t atom_string_overflows;
    size_t recursive_descent_overflows;
    size_t duplicate_compilation_attempts;
} vulnerability_context_t;

prefilter_t* prefilter_new(prefilter_op_t op) {
    prefilter_t* pf = malloc(sizeof(prefilter_t));
    if (!pf) return NULL;
    
    pf->op = op;
    pf->atom = NULL;
    pf->atom_len = 0;
    pf->subs = NULL;
    pf->unique_id = -1;
    pf->level = 0;
    
    if (op == PREFILTER_AND || op == PREFILTER_OR) {
        pf->subs = malloc(sizeof(prefilter_subs_t));
        if (!pf->subs) {
            free(pf);
            return NULL;
        }
        pf->subs->subs = NULL;
        pf->subs->sub_count = 0;
        pf->subs->sub_capacity = 0;
    }
    
    return pf;
}

void prefilter_free(prefilter_t* pf) {
    if (pf) {
        free(pf->atom);
        if (pf->subs) {
            for (size_t i = 0; i < pf->subs->sub_count; i++) {
                prefilter_free(pf->subs->subs[i]);
            }
            free(pf->subs->subs);
            free(pf->subs);
        }
        free(pf);
    }
}

prefilter_t* prefilter_atom_new(const char* atom, size_t atom_len) {
    prefilter_t* pf = prefilter_new(PREFILTER_ATOM);
    if (!pf) return NULL;
    
    pf->atom = malloc(atom_len + 1);
    if (!pf->atom) {
        prefilter_free(pf);
        return NULL;
    }
    
    memcpy(pf->atom, atom, atom_len);
    pf->atom[atom_len] = '\0';
    pf->atom_len = atom_len;
    
    return pf;
}

int prefilter_add_sub(prefilter_t* pf, prefilter_t* sub, vulnerability_context_t* ctx) {
    if (!pf || !pf->subs || !sub) return 0;
    
    // Check for excessive number of subs
    if (pf->subs->sub_count >= 50000) {
        ctx->node_explosion_detections++;
        return 0;
    }
    
    // Resize array if needed
    if (pf->subs->sub_count >= pf->subs->sub_capacity) {
        size_t new_capacity = pf->subs->sub_capacity == 0 ? 4 : pf->subs->sub_capacity * 2;
        
        if (new_capacity > SIZE_MAX / sizeof(prefilter_t*)) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        prefilter_t** new_subs = realloc(pf->subs->subs, 
                                        new_capacity * sizeof(prefilter_t*));
        if (!new_subs) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        pf->subs->subs = new_subs;
        pf->subs->sub_capacity = new_capacity;
    }
    
    pf->subs->subs[pf->subs->sub_count++] = sub;
    return 1;
}

node_set_t* node_set_new(size_t initial_size) {
    node_set_t* ns = malloc(sizeof(node_set_t));
    if (!ns) return NULL;
    
    ns->table_size = initial_size > 0 ? initial_size : 1024;
    ns->hash_table = calloc(ns->table_size, sizeof(prefilter_t*));
    ns->node_count = 0;
    
    if (!ns->hash_table) {
        free(ns);
        return NULL;
    }
    
    return ns;
}

void node_set_free(node_set_t* ns) {
    if (ns) {
        free(ns->hash_table);
        free(ns);
    }
}

// Simple hash function for prefilters
size_t prefilter_hash(prefilter_t* pf) {
    if (!pf) return 0;
    
    size_t hash = pf->op;
    
    if (pf->op == PREFILTER_ATOM && pf->atom) {
        for (size_t i = 0; i < pf->atom_len; i++) {
            hash = hash * 31 + (unsigned char)pf->atom[i];
        }
    } else if (pf->subs) {
        hash = hash * 31 + pf->subs->sub_count;
        for (size_t i = 0; i < pf->subs->sub_count && i < 10; i++) {
            hash = hash * 31 + pf->subs->subs[i]->unique_id;
        }
    }
    
    return hash;
}

// Check if two prefilters are equivalent
int prefilter_equal(prefilter_t* a, prefilter_t* b) {
    if (a == b) return 1;
    if (!a || !b) return 0;
    
    if (a->op != b->op) return 0;
    
    switch (a->op) {
        case PREFILTER_ATOM:
            return a->atom_len == b->atom_len && 
                   memcmp(a->atom, b->atom, a->atom_len) == 0;
        
        case PREFILTER_AND:
        case PREFILTER_OR:
            if (!a->subs || !b->subs) return 0;
            if (a->subs->sub_count != b->subs->sub_count) return 0;
            
            for (size_t i = 0; i < a->subs->sub_count; i++) {
                if (a->subs->subs[i]->unique_id != b->subs->subs[i]->unique_id) {
                    return 0;
                }
            }
            return 1;
        
        default:
            return 1;  // ALL and NONE are always equal to themselves
    }
}

// Find canonical node or insert new one
prefilter_t* node_set_find_or_insert(node_set_t* ns, prefilter_t* node, 
                                     vulnerability_context_t* ctx) {
    if (!ns || !node) return NULL;
    
    size_t hash = prefilter_hash(node) % ns->table_size;
    size_t original_hash = hash;
    int collision_count = 0;
    
    // Linear probing with collision detection
    while (ns->hash_table[hash] != NULL) {
        if (prefilter_equal(ns->hash_table[hash], node)) {
            return ns->hash_table[hash];  // Found existing node
        }
        
        hash = (hash + 1) % ns->table_size;
        collision_count++;
        
        // Detect excessive collisions
        if (collision_count > ns->table_size / 2) {
            ctx->hash_collision_overflows++;
            return NULL;
        }
        
        // Detect infinite loop in probing
        if (hash == original_hash) {
            ctx->hash_collision_overflows++;
            return NULL;
        }
    }
    
    // Check for table overflow
    if (ns->node_count >= ns->table_size * 0.75) {
        ctx->memory_exhaustion_attempts++;
        return NULL;
    }
    
    // Insert new node
    ns->hash_table[hash] = node;
    ns->node_count++;
    
    return node;
}

prefilter_tree_t* prefilter_tree_new(int min_atom_len) {
    prefilter_tree_t* tree = malloc(sizeof(prefilter_tree_t));
    if (!tree) return NULL;
    
    memset(tree, 0, sizeof(prefilter_tree_t));
    tree->min_atom_len = min_atom_len;
    tree->compiled = 0;
    
    return tree;
}

void tree_entry_free(tree_entry_t* entry) {
    if (entry) {
        free(entry->parents);
        free(entry->regexps);
    }
}

void prefilter_tree_free(prefilter_tree_t* tree) {
    if (tree) {
        for (size_t i = 0; i < tree->prefilter_count; i++) {
            prefilter_free(tree->prefilter_vec[i]);
        }
        free(tree->prefilter_vec);
        
        for (size_t i = 0; i < tree->entry_count; i++) {
            tree_entry_free(&tree->entries[i]);
        }
        free(tree->entries);
        
        for (size_t i = 0; i < tree->atom_string_count; i++) {
            free(tree->atom_strings[i]);
        }
        free(tree->atom_strings);
        
        free(tree->unfiltered);
        free(tree->atom_index_to_id);
        free(tree);
    }
}

int prefilter_tree_add(prefilter_tree_t* tree, prefilter_t* prefilter, 
                      vulnerability_context_t* ctx) {
    if (!tree || tree->compiled) {
        ctx->duplicate_compilation_attempts++;
        return 0;
    }
    
    // Check for excessive number of prefilters
    if (tree->prefilter_count >= 100000) {
        ctx->node_explosion_detections++;
        return 0;
    }
    
    // Resize array if needed
    if (tree->prefilter_count >= tree->prefilter_capacity) {
        size_t new_capacity = tree->prefilter_capacity == 0 ? 16 : tree->prefilter_capacity * 2;
        
        if (new_capacity > SIZE_MAX / sizeof(prefilter_t*)) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        prefilter_t** new_vec = realloc(tree->prefilter_vec, 
                                       new_capacity * sizeof(prefilter_t*));
        if (!new_vec) {
            ctx->memory_exhaustion_attempts++;
            return 0;
        }
        
        tree->prefilter_vec = new_vec;
        tree->prefilter_capacity = new_capacity;
    }
    
    tree->prefilter_vec[tree->prefilter_count++] = prefilter;
    return 1;
}

// Check if node should be kept based on filtering criteria
int keep_node(prefilter_t* node, int min_atom_len, vulnerability_context_t* ctx) {
    if (!node) return 0;
    
    switch (node->op) {
        case PREFILTER_ALL:
        case PREFILTER_NONE:
            return 0;  // Filter out trivial nodes
            
        case PREFILTER_ATOM:
            return (int)node->atom_len >= min_atom_len;
            
        case PREFILTER_AND:
            if (!node->subs) return 0;
            
            // Check for excessive AND children
            if (node->subs->sub_count > 1000) {
                ctx->node_explosion_detections++;
                return 0;
            }
            
            // Filter children recursively
            size_t kept_children = 0;
            for (size_t i = 0; i < node->subs->sub_count; i++) {
                if (keep_node(node->subs->subs[i], min_atom_len, ctx)) {
                    kept_children++;
                }
            }
            return kept_children > 0;
            
        case PREFILTER_OR:
            if (!node->subs) return 0;
            
            // Check for explosive OR alternatives
            if (node->subs->sub_count > 10000) {
                ctx->node_explosion_detections++;
                return 0;
            }
            
            // All OR children must be keepable
            for (size_t i = 0; i < node->subs->sub_count; i++) {
                if (!keep_node(node->subs->subs[i], min_atom_len, ctx)) {
                    return 0;
                }
            }
            return 1;
            
        default:
            return 0;
    }
}

// Add atom string with overflow checking
int add_atom_string(prefilter_tree_t* tree, const char* atom, size_t atom_len,
                   vulnerability_context_t* ctx) {
    if (!tree || !atom) return -1;
    
    // Check for excessive number of atoms
    if (tree->atom_string_count >= 100000) {
        ctx->atom_string_overflows++;
        return -1;
    }
    
    // Resize arrays if needed
    if (tree->atom_string_count >= tree->atom_string_capacity) {
        size_t new_capacity = tree->atom_string_capacity == 0 ? 256 : tree->atom_string_capacity * 2;
        
        if (new_capacity > SIZE_MAX / sizeof(char*)) {
            ctx->memory_exhaustion_attempts++;
            return -1;
        }
        
        char** new_strings = realloc(tree->atom_strings, new_capacity * sizeof(char*));
        if (!new_strings) {
            ctx->memory_exhaustion_attempts++;
            return -1;
        }
        tree->atom_strings = new_strings;
        tree->atom_string_capacity = new_capacity;
    }
    
    // Allocate atom string
    char* atom_copy = malloc(atom_len + 1);
    if (!atom_copy) {
        ctx->memory_exhaustion_attempts++;
        return -1;
    }
    
    memcpy(atom_copy, atom, atom_len);
    atom_copy[atom_len] = '\0';
    
    int index = tree->atom_string_count;
    tree->atom_strings[index] = atom_copy;
    tree->atom_string_count++;
    
    return index;
}

// Simulate topological sorting of prefilter nodes
int assign_unique_ids(prefilter_tree_t* tree, node_set_t* nodes, 
                     vulnerability_context_t* ctx) {
    if (!tree || !nodes) return 0;
    
    // Build vector of all filter nodes (topological order)
    prefilter_t** node_vec = malloc(100000 * sizeof(prefilter_t*));
    if (!node_vec) {
        ctx->memory_exhaustion_attempts++;
        return 0;
    }
    
    size_t node_vec_count = 0;
    size_t node_vec_capacity = 100000;
    
    // Add top level nodes
    for (size_t i = 0; i < tree->prefilter_count && node_vec_count < node_vec_capacity; i++) {
        prefilter_t* f = tree->prefilter_vec[i];
        
        if (!f) {
            // Add to unfiltered list
            if (tree->unfiltered_count >= tree->unfiltered_capacity) {
                size_t new_capacity = tree->unfiltered_capacity == 0 ? 16 : tree->unfiltered_capacity * 2;
                int* new_unfiltered = realloc(tree->unfiltered, new_capacity * sizeof(int));
                if (!new_unfiltered) {
                    ctx->memory_exhaustion_attempts++;
                    free(node_vec);
                    return 0;
                }
                tree->unfiltered = new_unfiltered;
                tree->unfiltered_capacity = new_capacity;
            }
            tree->unfiltered[tree->unfiltered_count++] = i;
        }
        
        node_vec[node_vec_count++] = f;
    }
    
    // Add descendant nodes (simulated BFS/DFS)
    size_t current_index = 0;
    int depth_limit = 100;  // Prevent infinite recursion
    
    while (current_index < node_vec_count && depth_limit-- > 0) {
        prefilter_t* f = node_vec[current_index++];
        
        if (!f) continue;
        
        // Check for stack overflow in recursive descent
        if (current_index > 50000) {
            ctx->recursive_descent_overflows++;
            break;
        }
        
        if (f->op == PREFILTER_AND || f->op == PREFILTER_OR) {
            if (f->subs) {
                for (size_t j = 0; j < f->subs->sub_count && node_vec_count < node_vec_capacity; j++) {
                    node_vec[node_vec_count++] = f->subs->subs[j];
                }
            }
        }
        
        // Check for node explosion
        if (node_vec_count > 50000) {
            ctx->topological_sort_failures++;
            break;
        }
    }
    
    // Assign unique IDs in reverse order (bottom-up)
    int unique_id = 0;
    for (int i = (int)node_vec_count - 1; i >= 0; i--) {
        prefilter_t* node = node_vec[i];
        if (!node) continue;
        
        // Check if node should be kept
        if (!keep_node(node, tree->min_atom_len, ctx)) {
            continue;
        }
        
        // Find or create canonical node
        prefilter_t* canonical = node_set_find_or_insert(nodes, node, ctx);
        if (!canonical) {
            continue;
        }
        
        if (canonical->unique_id < 0) {
            canonical->unique_id = unique_id++;
            
            // Add atom strings for ATOM nodes
            if (canonical->op == PREFILTER_ATOM && canonical->atom) {
                int atom_index = add_atom_string(tree, canonical->atom, 
                                                canonical->atom_len, ctx);
                if (atom_index >= 0) {
                    // Update atom mapping
                    if (tree->atom_mapping_count >= tree->atom_mapping_capacity) {
                        size_t new_capacity = tree->atom_mapping_capacity == 0 ? 256 : tree->atom_mapping_capacity * 2;
                        int* new_mapping = realloc(tree->atom_index_to_id, new_capacity * sizeof(int));
                        if (new_mapping) {
                            tree->atom_index_to_id = new_mapping;
                            tree->atom_mapping_capacity = new_capacity;
                        }
                    }
                    
                    if (tree->atom_mapping_count < tree->atom_mapping_capacity) {
                        tree->atom_index_to_id[tree->atom_mapping_count++] = canonical->unique_id;
                    }
                }
            }
        }
        
        // Limit number of unique nodes to prevent explosion
        if (unique_id > 100000) {
            ctx->node_explosion_detections++;
            break;
        }
    }
    
    free(node_vec);
    
    // Create entries for each unique node
    if (unique_id > 0) {
        tree->entries = malloc(unique_id * sizeof(tree_entry_t));
        if (!tree->entries) {
            ctx->entry_allocation_failures++;
            return 0;
        }
        
        tree->entry_count = unique_id;
        memset(tree->entries, 0, unique_id * sizeof(tree_entry_t));
        
        // Initialize entries (simplified)
        for (int i = 0; i < unique_id; i++) {
            tree->entries[i].propagate_up_at_count = 1;  // Default
        }
    }
    
    return 1;
}

// Main compile function with vulnerability detection
int prefilter_tree_compile(prefilter_tree_t* tree, vulnerability_context_t* ctx) {
    if (!tree) return 0;
    
    if (tree->compiled) {
        ctx->duplicate_compilation_attempts++;
        return 0;
    }
    
    // Handle empty tree
    if (tree->prefilter_count == 0) {
        tree->compiled = 1;
        return 1;
    }
    
    tree->compiled = 1;
    
    // Create node set for deduplication
    node_set_t* nodes = node_set_new(tree->prefilter_count * 4);
    if (!nodes) {
        ctx->memory_exhaustion_attempts++;
        return 0;
    }
    
    // Assign unique IDs and build atom vector
    int success = assign_unique_ids(tree, nodes, ctx);
    
    node_set_free(nodes);
    
    return success;
}

// Test function with vulnerability patterns
int test_prefilter_tree_compile_vulnerability(const uint8_t* data, size_t size, 
                                            vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    int min_atom_len = (data[0] % 8) + 1;  // 1-8
    size_t prefilter_count = (data[1] % 50) + 1;  // 1-50 prefilters
    
    // Create prefilter tree
    prefilter_tree_t* tree = prefilter_tree_new(min_atom_len);
    if (!tree) return 0;
    
    // Add prefilters based on input data
    for (size_t i = 0; i < prefilter_count && 8 + i * 16 < size; i++) {
        size_t offset = 8 + i * 16;
        prefilter_op_t op = data[offset] % 5;  // 5 prefilter ops
        
        prefilter_t* pf = prefilter_new(op);
        if (!pf) continue;
        
        if (op == PREFILTER_ATOM) {
            size_t atom_len = (data[offset + 1] % 32) + 1;  // 1-32 chars
            if (offset + 2 + atom_len <= size) {
                char* atom = malloc(atom_len + 1);
                if (atom) {
                    memcpy(atom, data + offset + 2, atom_len);
                    atom[atom_len] = '\0';
                    pf->atom = atom;
                    pf->atom_len = atom_len;
                }
            }
        } else if (op == PREFILTER_AND || op == PREFILTER_OR) {
            // Add some sub-prefilters
            size_t sub_count = (data[offset + 1] % 10) + 1;  // 1-10 subs
            
            for (size_t j = 0; j < sub_count && j < 5; j++) {
                char atom_str[16];
                snprintf(atom_str, sizeof(atom_str), "atom_%zu", j);
                prefilter_t* sub = prefilter_atom_new(atom_str, strlen(atom_str));
                if (sub) {
                    prefilter_add_sub(pf, sub, ctx);
                }
            }
        }
        
        prefilter_tree_add(tree, pf, ctx);
    }
    
    // Test compilation
    int compile_result = prefilter_tree_compile(tree, ctx);
    
    // Test edge cases
    
    // 1. Massive number of prefilters
    prefilter_tree_t* massive_tree = prefilter_tree_new(3);
    if (massive_tree) {
        for (int i = 0; i < 150000; i++) {
            char atom_str[32];
            snprintf(atom_str, sizeof(atom_str), "massive_atom_%d", i);
            prefilter_t* pf = prefilter_atom_new(atom_str, strlen(atom_str));
            if (pf) {
                if (!prefilter_tree_add(massive_tree, pf, ctx)) {
                    prefilter_free(pf);
                    break;
                }
            }
        }
        prefilter_tree_compile(massive_tree, ctx);
        prefilter_tree_free(massive_tree);
    }
    
    // 2. Very deep nesting
    prefilter_t* deep_root = prefilter_new(PREFILTER_AND);
    if (deep_root) {
        prefilter_t* current = deep_root;
        
        for (int i = 0; i < 1000 && current; i++) {
            prefilter_t* child = prefilter_new(PREFILTER_OR);
            if (child) {
                prefilter_add_sub(current, child, ctx);
                
                // Add a leaf atom
                char atom_str[16];
                snprintf(atom_str, sizeof(atom_str), "deep_%d", i);
                prefilter_t* leaf = prefilter_atom_new(atom_str, strlen(atom_str));
                if (leaf) {
                    prefilter_add_sub(child, leaf, ctx);
                }
                
                current = child;
            } else {
                break;
            }
        }
        
        prefilter_tree_t* deep_tree = prefilter_tree_new(3);
        if (deep_tree) {
            prefilter_tree_add(deep_tree, deep_root, ctx);
            prefilter_tree_compile(deep_tree, ctx);
            prefilter_tree_free(deep_tree);
        } else {
            prefilter_free(deep_root);
        }
    }
    
    // 3. Wide fanout
    prefilter_t* wide_root = prefilter_new(PREFILTER_OR);
    if (wide_root) {
        for (int i = 0; i < 20000; i++) {
            char atom_str[32];
            snprintf(atom_str, sizeof(atom_str), "wide_atom_%d", i);
            prefilter_t* leaf = prefilter_atom_new(atom_str, strlen(atom_str));
            if (leaf) {
                if (!prefilter_add_sub(wide_root, leaf, ctx)) {
                    prefilter_free(leaf);
                    break;
                }
            }
        }
        
        prefilter_tree_t* wide_tree = prefilter_tree_new(3);
        if (wide_tree) {
            prefilter_tree_add(wide_tree, wide_root, ctx);
            prefilter_tree_compile(wide_tree, ctx);
            prefilter_tree_free(wide_tree);
        } else {
            prefilter_free(wide_root);
        }
    }
    
    // 4. Double compilation attempt
    prefilter_tree_compile(tree, ctx);
    
    prefilter_tree_free(tree);
    
    return compile_result;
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
    for (int i = 0; i < 60 && i * 128 < size; i++) {
        test_prefilter_tree_compile_vulnerability(data + i * 128, 
                                                (size - i * 128) < 1024 ? (size - i * 128) : 1024, 
                                                &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.memory_exhaustion_attempts * 85;
    vulnerability_score += ctx.node_explosion_detections * 95;
    vulnerability_score += ctx.hash_collision_overflows * 80;
    vulnerability_score += ctx.topological_sort_failures * 90;
    vulnerability_score += ctx.entry_allocation_failures * 80;
    vulnerability_score += ctx.atom_string_overflows * 75;
    vulnerability_score += ctx.recursive_descent_overflows * 85;
    vulnerability_score += ctx.duplicate_compilation_attempts * 60;
    
    printf("PrefilterTree Compile Vulnerability Analysis:\n");
    printf("Memory exhaustion attempts: %zu (Score: +%zu)\n", ctx.memory_exhaustion_attempts, ctx.memory_exhaustion_attempts * 85);
    printf("Node explosion detections: %zu (Score: +%zu)\n", ctx.node_explosion_detections, ctx.node_explosion_detections * 95);
    printf("Hash collision overflows: %zu (Score: +%zu)\n", ctx.hash_collision_overflows, ctx.hash_collision_overflows * 80);
    printf("Topological sort failures: %zu (Score: +%zu)\n", ctx.topological_sort_failures, ctx.topological_sort_failures * 90);
    printf("Entry allocation failures: %zu (Score: +%zu)\n", ctx.entry_allocation_failures, ctx.entry_allocation_failures * 80);
    printf("Atom string overflows: %zu (Score: +%zu)\n", ctx.atom_string_overflows, ctx.atom_string_overflows * 75);
    printf("Recursive descent overflows: %zu (Score: +%zu)\n", ctx.recursive_descent_overflows, ctx.recursive_descent_overflows * 85);
    printf("Duplicate compilation attempts: %zu (Score: +%zu)\n", ctx.duplicate_compilation_attempts, ctx.duplicate_compilation_attempts * 60);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 250) ? 1 : 0;
}