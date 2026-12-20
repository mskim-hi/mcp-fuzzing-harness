#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <limits.h>

typedef enum {
    ANCHOR_UNANCHORED = 0,
    ANCHOR_START,
    ANCHOR_BOTH
} anchor_type_t;

typedef enum {
    MATCH_FIRST = 0,
    MATCH_LONGEST,
    MATCH_FULL
} match_kind_t;

typedef struct {
    const char* data;
    size_t size;
} string_view_t;

typedef struct {
    int* threads;
    size_t thread_capacity;
    size_t thread_count;
} thread_queue_t;

typedef struct {
    int thread_id;
    int pc;  // Program counter
    string_view_t* captures;
    int capture_count;
} nfa_thread_t;

typedef struct {
    nfa_thread_t** active_threads;
    nfa_thread_t** next_threads;
    size_t thread_capacity;
    size_t active_count;
    size_t next_count;
    thread_queue_t queue1;
    thread_queue_t queue2;
} nfa_state_t;

typedef struct {
    int inst_count;
    int capture_groups;
    size_t max_mem;
} prog_t;

typedef struct {
    size_t memory_exhaustion;
    size_t thread_proliferation;
    size_t capture_overflow;
    size_t excessive_iterations;
    size_t search_failures;
} vulnerability_context_t;

string_view_t string_view_new(const char* data, size_t size) {
    string_view_t sv;
    sv.data = data;
    sv.size = size;
    return sv;
}

const char* string_view_end_ptr(const string_view_t* sv) {
    return sv ? sv->data + sv->size : NULL;
}

prog_t* prog_new(int inst_count, int capture_groups, size_t max_mem) {
    prog_t* prog = malloc(sizeof(prog_t));
    if (!prog) return NULL;
    
    prog->inst_count = inst_count;
    prog->capture_groups = capture_groups;
    prog->max_mem = max_mem;
    
    return prog;
}

void prog_free(prog_t* prog) {
    free(prog);
}

thread_queue_t* thread_queue_new(size_t capacity, vulnerability_context_t* ctx) {
    thread_queue_t* tq = malloc(sizeof(thread_queue_t));
    if (!tq) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    tq->thread_capacity = capacity;
    tq->threads = malloc(capacity * sizeof(int));
    if (!tq->threads) {
        free(tq);
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    tq->thread_count = 0;
    return tq;
}

void thread_queue_free(thread_queue_t* tq) {
    if (tq) {
        free(tq->threads);
        free(tq);
    }
}

nfa_thread_t* nfa_thread_new(int thread_id, int capture_count, vulnerability_context_t* ctx) {
    nfa_thread_t* thread = malloc(sizeof(nfa_thread_t));
    if (!thread) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    thread->thread_id = thread_id;
    thread->pc = 0;
    thread->capture_count = capture_count;
    
    if (capture_count > 0) {
        // Check for excessive capture groups
        if (capture_count > 1000) {
            ctx->capture_overflow++;
            free(thread);
            return NULL;
        }
        
        thread->captures = malloc(capture_count * sizeof(string_view_t));
        if (!thread->captures) {
            free(thread);
            ctx->memory_exhaustion++;
            return NULL;
        }
        
        // Initialize captures
        for (int i = 0; i < capture_count; i++) {
            thread->captures[i] = string_view_new(NULL, 0);
        }
    } else {
        thread->captures = NULL;
    }
    
    return thread;
}

void nfa_thread_free(nfa_thread_t* thread) {
    if (thread) {
        free(thread->captures);
        free(thread);
    }
}

nfa_state_t* nfa_state_new(size_t max_threads, int capture_groups, vulnerability_context_t* ctx) {
    nfa_state_t* nfa = malloc(sizeof(nfa_state_t));
    if (!nfa) {
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    // Check for excessive thread allocation
    if (max_threads > 100000) {  // 100K thread limit
        ctx->thread_proliferation++;
        free(nfa);
        return NULL;
    }
    
    nfa->thread_capacity = max_threads;
    nfa->active_threads = malloc(max_threads * sizeof(nfa_thread_t*));
    nfa->next_threads = malloc(max_threads * sizeof(nfa_thread_t*));
    
    if (!nfa->active_threads || !nfa->next_threads) {
        free(nfa->active_threads);
        free(nfa->next_threads);
        free(nfa);
        ctx->memory_exhaustion++;
        return NULL;
    }
    
    nfa->active_count = 0;
    nfa->next_count = 0;
    
    // Initialize thread queues
    memset(&nfa->queue1, 0, sizeof(thread_queue_t));
    memset(&nfa->queue2, 0, sizeof(thread_queue_t));
    
    return nfa;
}

void nfa_state_free(nfa_state_t* nfa) {
    if (nfa) {
        // Free active threads
        for (size_t i = 0; i < nfa->active_count; i++) {
            nfa_thread_free(nfa->active_threads[i]);
        }
        
        // Free next threads
        for (size_t i = 0; i < nfa->next_count; i++) {
            nfa_thread_free(nfa->next_threads[i]);
        }
        
        free(nfa->active_threads);
        free(nfa->next_threads);
        thread_queue_free(&nfa->queue1);
        thread_queue_free(&nfa->queue2);
        free(nfa);
    }
}

int nfa_add_thread(nfa_state_t* nfa, nfa_thread_t* thread, vulnerability_context_t* ctx) {
    if (!nfa || !thread) return 0;
    
    if (nfa->next_count >= nfa->thread_capacity) {
        ctx->thread_proliferation++;
        return 0;
    }
    
    nfa->next_threads[nfa->next_count] = thread;
    nfa->next_count++;
    return 1;
}

void nfa_swap_thread_lists(nfa_state_t* nfa) {
    if (!nfa) return;
    
    // Swap active and next thread lists
    nfa_thread_t** tmp = nfa->active_threads;
    nfa->active_threads = nfa->next_threads;
    nfa->next_threads = tmp;
    
    nfa->active_count = nfa->next_count;
    nfa->next_count = 0;
}

// Simulate NFA step execution with memory management
int nfa_step(nfa_state_t* nfa, char input_char, const string_view_t* text, 
            int text_pos, prog_t* prog, vulnerability_context_t* ctx) {
    if (!nfa || !prog) return 0;
    
    int threads_processed = 0;
    const int max_thread_processing = 10000;  // Prevent excessive processing
    
    for (size_t i = 0; i < nfa->active_count && threads_processed < max_thread_processing; i++) {
        nfa_thread_t* thread = nfa->active_threads[i];
        if (!thread) continue;
        
        threads_processed++;
        
        // Simulate instruction execution
        int pc = thread->pc;
        
        // Simple instruction simulation
        if (pc < prog->inst_count) {
            // Simulate different instruction types
            int inst_type = pc % 8;  // 8 instruction types
            
            switch (inst_type) {
                case 0:  // ByteRange instruction
                    if (input_char >= 'a' && input_char <= 'z') {
                        // Create new thread for next position
                        nfa_thread_t* new_thread = nfa_thread_new(thread->thread_id, 
                                                                thread->capture_count, ctx);
                        if (new_thread) {
                            new_thread->pc = pc + 1;
                            // Copy captures
                            if (thread->captures && new_thread->captures) {
                                for (int j = 0; j < thread->capture_count; j++) {
                                    new_thread->captures[j] = thread->captures[j];
                                }
                            }
                            nfa_add_thread(nfa, new_thread, ctx);
                        }
                    }
                    break;
                    
                case 1:  // Capture start
                    if (thread->captures && thread->capture_count > 0) {
                        int capture_idx = pc % thread->capture_count;
                        thread->captures[capture_idx] = string_view_new(text->data + text_pos, 0);
                    }
                    thread->pc++;
                    nfa_add_thread(nfa, thread, ctx);
                    nfa->active_threads[i] = NULL;  // Don't free, moved to next
                    break;
                    
                case 2:  // Capture end
                    if (thread->captures && thread->capture_count > 0) {
                        int capture_idx = pc % thread->capture_count;
                        if (thread->captures[capture_idx].data) {
                            size_t new_size = (text->data + text_pos) - thread->captures[capture_idx].data;
                            thread->captures[capture_idx].size = new_size;
                        }
                    }
                    thread->pc++;
                    nfa_add_thread(nfa, thread, ctx);
                    nfa->active_threads[i] = NULL;
                    break;
                    
                case 3:  // Split (create multiple threads)
                    {
                        // Create thread for first path
                        nfa_thread_t* thread1 = nfa_thread_new(thread->thread_id * 2, 
                                                             thread->capture_count, ctx);
                        if (thread1) {
                            thread1->pc = pc + 1;
                            nfa_add_thread(nfa, thread1, ctx);
                        }
                        
                        // Create thread for second path
                        nfa_thread_t* thread2 = nfa_thread_new(thread->thread_id * 2 + 1, 
                                                             thread->capture_count, ctx);
                        if (thread2) {
                            thread2->pc = pc + 2;
                            nfa_add_thread(nfa, thread2, ctx);
                        }
                    }
                    break;
                    
                case 4:  // Match (success)
                    return 1;  // Found a match
                    
                default:
                    thread->pc++;
                    nfa_add_thread(nfa, thread, ctx);
                    nfa->active_threads[i] = NULL;
                    break;
            }
        }
    }
    
    // Clean up processed threads that weren't moved
    for (size_t i = 0; i < nfa->active_count; i++) {
        if (nfa->active_threads[i]) {
            nfa_thread_free(nfa->active_threads[i]);
            nfa->active_threads[i] = NULL;
        }
    }
    
    if (threads_processed >= max_thread_processing) {
        ctx->excessive_iterations++;
    }
    
    return 0;  // No match yet
}

// Simulate NFA search with vulnerability detection
int nfa_search(prog_t* prog, const string_view_t* text, const string_view_t* context,
               int anchored, int longest, string_view_t* match, int nmatch,
               vulnerability_context_t* ctx) {
    if (!prog || !text || !context) return 0;
    
    // Calculate thread limits
    size_t max_threads = prog->inst_count * 2;
    if (max_threads > 50000) {  // Cap thread count
        ctx->thread_proliferation++;
        max_threads = 50000;
    }
    
    // Create NFA state
    nfa_state_t* nfa = nfa_state_new(max_threads, prog->capture_groups, ctx);
    if (!nfa) return 0;
    
    // Create initial thread
    nfa_thread_t* initial_thread = nfa_thread_new(0, prog->capture_groups, ctx);
    if (!initial_thread) {
        nfa_state_free(nfa);
        return 0;
    }
    
    initial_thread->pc = 0;  // Start at beginning of program
    nfa_add_thread(nfa, initial_thread, ctx);
    nfa_swap_thread_lists(nfa);
    
    int text_len = text->size;
    int found_match = 0;
    int iterations = 0;
    const int max_iterations = text_len * prog->inst_count;
    
    // Check for potential iteration overflow
    if (text_len > 0 && prog->inst_count > INT_MAX / text_len) {
        ctx->excessive_iterations++;
        nfa_state_free(nfa);
        return 0;
    }
    
    // Main search loop
    for (int pos = 0; pos <= text_len && iterations < max_iterations; pos++) {
        iterations++;
        
        if (nfa->active_count == 0) {
            if (!anchored && pos < text_len) {
                // Add new start thread for unanchored search
                nfa_thread_t* new_start = nfa_thread_new(pos, prog->capture_groups, ctx);
                if (new_start) {
                    new_start->pc = 0;
                    nfa_add_thread(nfa, new_start, ctx);
                    nfa_swap_thread_lists(nfa);
                }
            } else {
                break;  // No more threads to process
            }
        }
        
        char input_char = (pos < text_len) ? text->data[pos] : '\0';
        
        if (nfa_step(nfa, input_char, text, pos, prog, ctx)) {
            found_match = 1;
            if (match && nmatch > 0) {
                match[0] = string_view_new(text->data, pos);
            }
            if (!longest) {
                break;  // First match is sufficient
            }
        }
        
        nfa_swap_thread_lists(nfa);
        
        // Check for thread explosion
        if (nfa->active_count > max_threads / 2) {
            ctx->thread_proliferation++;
        }
    }
    
    if (iterations >= max_iterations) {
        ctx->excessive_iterations++;
    }
    
    nfa_state_free(nfa);
    return found_match;
}

// Simulate Prog::SearchNFA with vulnerability detection
int simulate_prog_search_nfa(prog_t* prog, const string_view_t* text,
                            const string_view_t* context, anchor_type_t anchor,
                            match_kind_t kind, string_view_t* match, int nmatch,
                            vulnerability_context_t* ctx) {
    if (!prog || !text || !context) return 0;
    
    // Handle full match case
    string_view_t sp = {0};
    if (kind == MATCH_FULL) {
        anchor = ANCHOR_START;
        if (nmatch == 0) {
            match = &sp;
            nmatch = 1;
        }
    }
    
    // Run the search
    int anchored = (anchor == ANCHOR_START || anchor == ANCHOR_BOTH);
    int longest = (kind != MATCH_FIRST);
    
    int result = nfa_search(prog, text, context, anchored, longest, 
                          match, nmatch, ctx);
    
    if (result && kind == MATCH_FULL && match && nmatch > 0) {
        // Check that full match covers entire text
        const char* match_end = string_view_end_ptr(&match[0]);
        const char* text_end = string_view_end_ptr(text);
        if (match_end != text_end) {
            result = 0;
        }
    }
    
    return result;
}

int test_prog_search_nfa_vulnerability(const uint8_t* data, size_t size, 
                                      vulnerability_context_t* ctx) {
    if (!data || size < 8) return 0;
    
    // Parse input parameters
    int inst_count = (data[0] % 50) + 1;      // 1-50 instructions
    int capture_groups = data[1] % 16;        // 0-15 capture groups
    size_t text_len = data[2] % 64 + 1;       // 1-64 characters
    size_t context_len = text_len + (data[3] % 32); // Context >= text
    anchor_type_t anchor = data[4] % 3;       // 0-2
    match_kind_t kind = data[5] % 3;          // 0-2
    int nmatch = (data[6] % 8) + 1;           // 1-8 matches
    size_t max_mem = 1024 * 1024;             // 1MB max
    
    if (size < 7 + text_len) return 0;
    
    // Create program
    prog_t* prog = prog_new(inst_count, capture_groups, max_mem);
    if (!prog) return 0;
    
    // Extract text and context
    string_view_t text = string_view_new((const char*)(data + 7), text_len);
    
    char* context_buf = malloc(context_len + 1);
    if (!context_buf) {
        prog_free(prog);
        return 0;
    }
    
    memcpy(context_buf, data + 7, text_len);
    if (context_len > text_len) {
        size_t extra_len = context_len - text_len;
        if (7 + text_len + extra_len <= size) {
            memcpy(context_buf + text_len, data + 7 + text_len, extra_len);
        } else {
            memset(context_buf + text_len, 'x', extra_len);
        }
    }
    context_buf[context_len] = '\0';
    
    string_view_t context = string_view_new(context_buf, context_len);
    
    // Allocate match array
    string_view_t* match = malloc(nmatch * sizeof(string_view_t));
    if (!match) {
        free(context_buf);
        prog_free(prog);
        return 0;
    }
    
    // Test search
    int result = simulate_prog_search_nfa(prog, &text, &context, anchor, 
                                        kind, match, nmatch, ctx);
    
    // Test with edge cases
    
    // 1. Very high instruction count
    prog_t* large_prog = prog_new(10000, capture_groups, max_mem);
    if (large_prog) {
        simulate_prog_search_nfa(large_prog, &text, &context, anchor, 
                               kind, match, nmatch, ctx);
        prog_free(large_prog);
    }
    
    // 2. Many capture groups
    prog_t* capture_prog = prog_new(inst_count, 500, max_mem);
    if (capture_prog) {
        simulate_prog_search_nfa(capture_prog, &text, &context, anchor, 
                               kind, match, nmatch, ctx);
        prog_free(capture_prog);
    }
    
    // 3. Very long text
    char* long_text = malloc(5001);
    if (long_text) {
        memset(long_text, 'a', 5000);
        long_text[5000] = '\0';
        string_view_t long_sv = string_view_new(long_text, 5000);
        simulate_prog_search_nfa(prog, &long_sv, &long_sv, anchor, 
                               kind, match, nmatch, ctx);
        free(long_text);
    }
    
    // Cleanup
    free(match);
    free(context_buf);
    prog_free(prog);
    
    return result;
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
    for (int i = 0; i < 100 && i * 32 < size; i++) {
        test_prog_search_nfa_vulnerability(data + i * 32, 
                                         (size - i * 32) < 1024 ? (size - i * 32) : 1024, 
                                         &ctx);
    }
    
    // Calculate vulnerability score
    int vulnerability_score = 0;
    vulnerability_score += ctx.memory_exhaustion * 85;
    vulnerability_score += ctx.thread_proliferation * 90;
    vulnerability_score += ctx.capture_overflow * 75;
    vulnerability_score += ctx.excessive_iterations * 80;
    vulnerability_score += ctx.search_failures * 60;
    
    printf("Prog SearchNFA Vulnerability Analysis:\n");
    printf("Memory exhaustion: %zu (Score: +%zu)\n", ctx.memory_exhaustion, ctx.memory_exhaustion * 85);
    printf("Thread proliferation: %zu (Score: +%zu)\n", ctx.thread_proliferation, ctx.thread_proliferation * 90);
    printf("Capture overflow: %zu (Score: +%zu)\n", ctx.capture_overflow, ctx.capture_overflow * 75);
    printf("Excessive iterations: %zu (Score: +%zu)\n", ctx.excessive_iterations, ctx.excessive_iterations * 80);
    printf("Search failures: %zu (Score: +%zu)\n", ctx.search_failures, ctx.search_failures * 60);
    printf("Total vulnerability score: %d\n", vulnerability_score);
    
    free(data);
    
    return (vulnerability_score > 200) ? 1 : 0;
}