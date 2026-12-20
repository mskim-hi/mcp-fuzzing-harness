#!/usr/bin/env python3
"""
RE2 Vulnerability Test Data Generator
Generates test cases targeting specific vulnerability patterns based on functions.csv analysis
"""

import os
import random
import string
import itertools

def generate_parser_confusion_patterns():
    """Generate patterns that confuse the regex parser (Regexp::Parse vulnerabilities)"""
    patterns = []
    
    # 1. Deep nesting patterns (stack overflow)
    for depth in [50, 100, 200, 500]:
        pattern = "(" * depth + "a" + ")" * depth
        patterns.append(("deep_nesting", pattern))
    
    # 2. Unclosed groups and brackets
    patterns.extend([
        ("unclosed_group", "(((((abc"),
        ("unclosed_bracket", "[[[[[abc"),
        ("mixed_unclosed", "([([([abc"),
        ("escape_confusion", "\\\\\\\\\\"),
        ("invalid_escape", "\\q\\x\\z"),
    ])
    
    # 3. Malformed quantifiers
    patterns.extend([
        ("invalid_quantifier", "a{"),
        ("huge_quantifier", "a{999999999999999999999}"),
        ("negative_quantifier", "a{-5}"),
        ("reversed_quantifier", "a{10,5}"),
    ])
    
    # 4. Character class confusion
    patterns.extend([
        ("unclosed_charclass", "[abc"),
        ("nested_charclass", "[[[[abc]]]]"),
        ("invalid_range", "[z-a]"),
        ("huge_charclass", "[" + "".join(chr(i) for i in range(32, 127)) + "]"),
    ])
    
    return patterns

def generate_redos_patterns():
    """Generate Regular expression Denial of Service (ReDoS) patterns"""
    patterns = []
    
    # 1. Nested quantifiers (catastrophic backtracking)
    nested_quantifiers = [
        ("nested_plus", "(a+)+b"),
        ("nested_star", "(a*)*b"), 
        ("nested_question", "(a?)*b"),
        ("triple_nested", "((a+)+)+b"),
        ("mixed_nested", "(a+)*(b*)+c"),
    ]
    
    # Generate pathological inputs for each pattern
    for name, pattern in nested_quantifiers:
        # Create input that doesn't match but causes maximum backtracking
        pathological_input = "a" * 20 + "c"  # No 'b' at end
        patterns.append((f"{name}_pattern", pattern))
        patterns.append((f"{name}_input", pathological_input))
    
    # 2. Alternation explosion
    alternation_patterns = []
    for num_alts in [5, 10, 20]:
        # Create patterns like (a|a|a|a|a)*
        alt_pattern = "(" + "|".join(["a"] * num_alts) + ")*b"
        alternation_patterns.append((f"alternation_{num_alts}", alt_pattern))
    
    patterns.extend(alternation_patterns)
    
    # 3. Complex patterns with multiple vulnerability vectors
    complex_patterns = [
        ("evil_regex_1", "(a+)+$"),
        ("evil_regex_2", "(a|a)*$"),
        ("evil_regex_3", "(a|b)*a(a|b){10}c"),
        ("evil_regex_4", "^(a+)+$"),
        ("evil_regex_5", "^(([a-z])+)+$"),
    ]
    patterns.extend(complex_patterns)
    
    return patterns

def generate_memory_exhaustion_patterns():
    """Generate patterns that cause memory exhaustion"""
    patterns = []
    
    # 1. DFA state explosion
    # Large character classes
    for size in [100, 500, 1000]:
        charset = "".join(random.choices(string.ascii_letters + string.digits, k=size))
        pattern = f"[{charset}]*"
        patterns.append((f"large_charset_{size}", pattern))
    
    # 2. Many capture groups
    for num_groups in [50, 100, 200]:
        pattern = "".join(f"(group{i})" for i in range(num_groups))
        patterns.append((f"many_captures_{num_groups}", pattern))
    
    # 3. Complex alternations (state explosion)
    for num_branches in [20, 50, 100]:
        branches = [f"branch{i}" for i in range(num_branches)]
        pattern = "(" + "|".join(branches) + ")*"
        patterns.append((f"many_alternations_{num_branches}", pattern))
    
    # 4. Unicode patterns (character processing overhead)
    unicode_patterns = [
        ("unicode_classes", r"[\p{L}\p{N}\p{S}]*"),
        ("unicode_ranges", r"[\x{0000}-\x{FFFF}]*"),
        ("emoji_pattern", r"[\x{1F600}-\x{1F64F}]*"),  # Emoticons
    ]
    patterns.extend(unicode_patterns)
    
    return patterns

def generate_buffer_overflow_patterns():
    """Generate patterns that might cause buffer overflows"""
    patterns = []
    
    # 1. Very long patterns
    for length in [1000, 5000, 10000]:
        long_pattern = "a" * length
        patterns.append((f"long_pattern_{length}", long_pattern))
    
    # 2. Patterns with many escape sequences
    escape_patterns = []
    for num_escapes in [100, 500, 1000]:
        pattern = "".join(f"\\x{i:02x}" for i in range(num_escapes % 256))
        patterns.append((f"many_escapes_{num_escapes}", pattern))
    
    # 3. Complex UTF-8 sequences
    utf8_patterns = [
        ("utf8_boundary", "\xC0\x80"),  # Overlong encoding
        ("utf8_continuation", "\x80\x80\x80"),  # Invalid continuation
        ("utf8_surrogate", "\xED\xA0\x80"),  # UTF-16 surrogate
    ]
    patterns.extend(utf8_patterns)
    
    return patterns

def generate_integer_overflow_patterns():
    """Generate patterns that might cause integer overflows"""
    patterns = []
    
    # Large quantifier values
    large_numbers = [
        ("max_uint32", "a{4294967295}"),
        ("near_overflow", "a{4294967290,4294967295}"),
        ("double_overflow", "a{18446744073709551615}"),  # uint64_max
    ]
    patterns.extend(large_numbers)
    
    # Patterns that multiply to cause overflow
    multiplication_patterns = [
        ("multiply_overflow", "a{65536,65536}"),  # 65536^2 = overflow
        ("nested_multiply", "(a{1000}){1000}"),
    ]
    patterns.extend(multiplication_patterns)
    
    return patterns

def save_patterns_to_files(output_dir):
    """Save all generated patterns to test files"""
    os.makedirs(output_dir, exist_ok=True)
    
    pattern_generators = [
        ("parser_confusion", generate_parser_confusion_patterns),
        ("redos_attack", generate_redos_patterns),
        ("memory_exhaustion", generate_memory_exhaustion_patterns),
        ("buffer_overflow", generate_buffer_overflow_patterns),
        ("integer_overflow", generate_integer_overflow_patterns),
    ]
    
    all_patterns = []
    
    for category, generator in pattern_generators:
        print(f"Generating {category} patterns...")
        patterns = generator()
        
        # Save category-specific file
        category_file = os.path.join(output_dir, f"{category}_patterns.txt")
        with open(category_file, 'w') as f:
            f.write(f"# {category.replace('_', ' ').title()} Test Patterns\n")
            f.write(f"# Generated for RE2 vulnerability testing\n\n")
            for name, pattern in patterns:
                f.write(f"# {name}\n{pattern}\n\n")
        
        print(f"  Saved {len(patterns)} patterns to {category_file}")
        all_patterns.extend(patterns)
    
    # Save combined file
    combined_file = os.path.join(output_dir, "all_vulnerability_patterns.txt")
    with open(combined_file, 'w') as f:
        f.write("# All RE2 Vulnerability Test Patterns\n")
        f.write(f"# Total patterns: {len(all_patterns)}\n\n")
        for name, pattern in all_patterns:
            f.write(f"{pattern}\n")
    
    print(f"\nTotal patterns generated: {len(all_patterns)}")
    print(f"Combined file: {combined_file}")
    
    return all_patterns

def generate_corpus_files(output_dir):
    """Generate binary corpus files for fuzzing"""
    corpus_dir = os.path.join(output_dir, "corpus")
    os.makedirs(corpus_dir, exist_ok=True)
    
    # Get all patterns
    all_patterns = []
    pattern_generators = [
        generate_parser_confusion_patterns,
        generate_redos_patterns,
        generate_memory_exhaustion_patterns,
        generate_buffer_overflow_patterns,
        generate_integer_overflow_patterns,
    ]
    
    for generator in pattern_generators:
        all_patterns.extend(generator())
    
    # Save each pattern as a binary file
    for i, (name, pattern) in enumerate(all_patterns):
        filename = f"{i:04d}_{name}"
        filepath = os.path.join(corpus_dir, filename)
        with open(filepath, 'wb') as f:
            f.write(pattern.encode('utf-8', errors='replace'))
    
    # Generate some random binary data
    for i in range(100):
        filename = f"random_{i:04d}"
        filepath = os.path.join(corpus_dir, filename)
        random_data = bytes(random.randint(0, 255) for _ in range(random.randint(1, 1000)))
        with open(filepath, 'wb') as f:
            f.write(random_data)
    
    print(f"\nCorpus files saved to: {corpus_dir}")
    print(f"Total corpus files: {len(os.listdir(corpus_dir))}")

if __name__ == "__main__":
    print("RE2 Vulnerability Test Data Generator")
    print("=====================================")
    
    output_dir = "./test_data"
    
    # Generate and save patterns
    patterns = save_patterns_to_files(output_dir)
    
    # Generate corpus files for fuzzing
    generate_corpus_files(output_dir)
    
    print(f"\nTest data generation complete!")
    print(f"Output directory: {output_dir}")
    print("\nUsage:")
    print(f"  ./build/standalone_parse_harness {output_dir}/parser_confusion_patterns.txt")
    print(f"  ./build/redos_simulation_harness {output_dir}/redos_attack_patterns.txt")
    print(f"  ./build/memory_vuln_harness {output_dir}/memory_exhaustion_patterns.txt")
    print(f"\nFor fuzzing:")
    print(f"  ./build/standalone_parse_harness_fuzzer {output_dir}/corpus/")