#include <json/json.h>
#include <cstdint>
#include <string>
#include <memory>
#include <limits>

// Value query and basic manipulation harness
// Targets: type queries, size/empty/clear, basic conversions
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    try {
        uint32_t config = *reinterpret_cast<const uint32_t*>(data);
        const char* json_data = reinterpret_cast<const char*>(data + 4);
        size_t json_size = size - 4;
        
        // Test case selection
        uint8_t test_mode = config & 0xFF;
        
        // Create various Value objects for testing
        Json::Value null_value; // Default null
        Json::Value bool_value(config & 0x1);
        Json::Value int_value(static_cast<Json::Int>(config));
        Json::Value uint_value(static_cast<Json::UInt>(config >> 16));
        Json::Value double_value(static_cast<double>(config) / 1000.0);
        Json::Value array_value(Json::arrayValue);
        Json::Value object_value(Json::objectValue);
        
        // Add some content to array and object
        for (int i = 0; i < 5; i++) {
            array_value.append(i);
            object_value["key_" + std::to_string(i)] = "value_" + std::to_string(i);
        }
        
        Json::Value string_value;
        if (json_size > 0) {
            string_value = Json::Value(std::string(json_data, std::min(json_size, size_t(1000))));
        } else {
            string_value = Json::Value("default_string");
        }
        
        // Array of different value types for comprehensive testing
        Json::Value test_values[] = {
            null_value, bool_value, int_value, uint_value, 
            double_value, string_value, array_value, object_value
        };
        
        switch (test_mode % 12) {
            case 0: { // Test all type query functions
                for (auto& value : test_values) {
                    try {
                        // Test all type query methods
                        bool is_null = value.isNull();
                        bool is_bool = value.isBool();
                        bool is_int = value.isInt();
                        bool is_double = value.isDouble();
                        bool is_string = value.isString();
                        bool is_array = value.isArray();
                        bool is_object = value.isObject();
                        
                        // Additional type queries
                        bool is_int64 = value.isInt64();
                        bool is_uint = value.isUInt();
                        bool is_uint64 = value.isUInt64();
                        bool is_integral = value.isIntegral();
                        bool is_numeric = value.isNumeric();
                        
                        // Test type() method
                        Json::ValueType type = value.type();
                        
                        // Test operator bool()
                        bool explicit_bool = static_cast<bool>(value);
                        
                    } catch (...) {}
                }
                break;
            }
            
            case 1: { // Test size/empty operations with edge cases
                for (auto& value : test_values) {
                    try {
                        // Test size() - should work for arrays/objects, others return 0
                        Json::ArrayIndex size_result = value.size();
                        
                        // Test empty() - complement of size for arrays/objects
                        bool is_empty = value.empty();
                        
                        // Verify consistency
                        if (value.isArray() || value.isObject()) {
                            bool consistent = (size_result == 0) == is_empty;
                        }
                        
                    } catch (...) {}
                }
                
                // Test with very large arrays (potential overflow)
                Json::Value large_array(Json::arrayValue);
                try {
                    int max_size = (config >> 8) & 0xFFFF;
                    max_size = max_size % 1000; // Limit to prevent OOM
                    
                    for (int i = 0; i < max_size; i++) {
                        large_array.append(i);
                    }
                    
                    Json::ArrayIndex large_size = large_array.size();
                    bool large_empty = large_array.empty();
                    
                } catch (...) {}
                break;
            }
            
            case 2: { // Test clear() operation on various types
                for (auto& value : test_values) {
                    try {
                        Json::Value copy_value = value; // Create copy for testing
                        
                        // Test clear() operation
                        copy_value.clear();
                        
                        // Verify state after clear
                        bool empty_after_clear = copy_value.empty();
                        Json::ArrayIndex size_after_clear = copy_value.size();
                        Json::ValueType type_after_clear = copy_value.type();
                        
                        // For arrays/objects, clear should make them empty but keep type
                        // For other types, behavior may vary
                        
                    } catch (...) {}
                }
                break;
            }
            
            case 3: { // Test asBool() with edge cases
                for (auto& value : test_values) {
                    try {
                        // Test boolean conversion
                        bool bool_result = value.asBool();
                        
                        // Test consistency with operator bool
                        bool explicit_bool = static_cast<bool>(value);
                        
                    } catch (...) {}
                }
                
                // Test with extreme values
                try {
                    Json::Value zero_int(0);
                    Json::Value zero_double(0.0);
                    Json::Value negative_zero(-0.0);
                    Json::Value nan_value(std::numeric_limits<double>::quiet_NaN());
                    Json::Value inf_value(std::numeric_limits<double>::infinity());
                    Json::Value empty_string("");
                    Json::Value whitespace_string("   ");
                    
                    Json::Value extreme_values[] = {
                        zero_int, zero_double, negative_zero, nan_value,
                        inf_value, empty_string, whitespace_string
                    };
                    
                    for (auto& val : extreme_values) {
                        bool bool_conv = val.asBool();
                    }
                    
                } catch (...) {}
                break;
            }
            
            case 4: { // Test type queries with modified objects
                Json::Value mutable_value(Json::objectValue);
                
                try {
                    // Start as object
                    bool initial_is_object = mutable_value.isObject();
                    
                    // Add/remove members and test type consistency
                    mutable_value["key1"] = "value1";
                    bool still_object1 = mutable_value.isObject();
                    
                    mutable_value.clear();
                    bool still_object2 = mutable_value.isObject();
                    bool is_empty_after = mutable_value.empty();
                    
                    // Test with array operations on object (should fail gracefully)
                    try {
                        mutable_value.append("should_fail");
                        bool type_after_append = mutable_value.isObject();
                    } catch (...) {}
                    
                } catch (...) {}
                break;
            }
            
            case 5: { // Test edge cases with parsed JSON
                if (json_size > 0) {
                    try {
                        Json::CharReaderBuilder builder;
                        std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                        
                        Json::Value parsed_value;
                        std::string errors;
                        
                        bool success = reader->parse(json_data, json_data + json_size, &parsed_value, &errors);
                        
                        if (success) {
                            // Test all query operations on parsed value
                            Json::ValueType parsed_type = parsed_value.type();
                            bool is_null = parsed_value.isNull();
                            bool is_bool = parsed_value.isBool();
                            bool is_numeric = parsed_value.isNumeric();
                            bool is_string = parsed_value.isString();
                            bool is_array = parsed_value.isArray();
                            bool is_object = parsed_value.isObject();
                            
                            Json::ArrayIndex parsed_size = parsed_value.size();
                            bool parsed_empty = parsed_value.empty();
                            
                            // Test conversion operations
                            if (!parsed_value.isNull()) {
                                bool as_bool = parsed_value.asBool();
                            }
                        }
                        
                    } catch (...) {}
                }
                break;
            }
            
            case 6: { // Test size/empty with nested structures
                Json::Value nested(Json::objectValue);
                
                try {
                    // Create nested structure
                    for (int i = 0; i < 5; i++) {
                        Json::Value inner_array(Json::arrayValue);
                        for (int j = 0; j < i; j++) {
                            inner_array.append(j);
                        }
                        nested["array_" + std::to_string(i)] = inner_array;
                    }
                    
                    // Test queries on nested structure
                    Json::ArrayIndex nested_size = nested.size();
                    bool nested_empty = nested.empty();
                    bool nested_is_object = nested.isObject();
                    
                    // Test queries on inner elements
                    for (int i = 0; i < 5; i++) {
                        std::string key = "array_" + std::to_string(i);
                        if (nested.isMember(key)) {
                            Json::Value& inner = nested[key];
                            Json::ArrayIndex inner_size = inner.size();
                            bool inner_empty = inner.empty();
                            bool inner_is_array = inner.isArray();
                        }
                    }
                    
                } catch (...) {}
                break;
            }
            
            case 7: { // Test type consistency during modifications
                Json::Value test_value(Json::arrayValue);
                
                try {
                    // Array operations
                    bool is_array_initial = test_value.isArray();
                    Json::ArrayIndex size_initial = test_value.size();
                    
                    test_value.append(42);
                    bool is_array_after_append = test_value.isArray();
                    Json::ArrayIndex size_after_append = test_value.size();
                    
                    test_value.clear();
                    bool is_array_after_clear = test_value.isArray();
                    Json::ArrayIndex size_after_clear = test_value.size();
                    bool empty_after_clear = test_value.empty();
                    
                    // Try to use as object (should maintain type or convert gracefully)
                    test_value["key"] = "value";
                    Json::ValueType final_type = test_value.type();
                    
                } catch (...) {}
                break;
            }
            
            case 8: { // Test with extreme numeric values
                try {
                    Json::Value max_int(std::numeric_limits<Json::Int>::max());
                    Json::Value min_int(std::numeric_limits<Json::Int>::min());
                    Json::Value max_uint(std::numeric_limits<Json::UInt>::max());
                    
                    Json::Value extreme_nums[] = {max_int, min_int, max_uint};
                    
                    for (auto& val : extreme_nums) {
                        bool is_int = val.isInt();
                        bool is_uint = val.isUInt();
                        bool is_numeric = val.isNumeric();
                        bool is_integral = val.isIntegral();
                        
                        Json::ArrayIndex size_val = val.size(); // Should be 0
                        bool empty_val = val.empty(); // Should be true
                        
                        bool bool_conv = val.asBool();
                    }
                    
                } catch (...) {}
                break;
            }
            
            case 9: { // Test with string edge cases
                try {
                    Json::Value empty_str("");
                    Json::Value null_str(static_cast<const char*>(nullptr));
                    Json::Value long_str(std::string(10000, 'A'));
                    
                    if (json_size > 0) {
                        // Use fuzzer data for string content
                        std::string fuzzer_str(json_data, json_size);
                        Json::Value fuzzer_string_val(fuzzer_str);
                        
                        bool is_string = fuzzer_string_val.isString();
                        Json::ArrayIndex string_size = fuzzer_string_val.size();
                        bool string_empty = fuzzer_string_val.empty();
                        bool string_as_bool = fuzzer_string_val.asBool();
                    }
                    
                } catch (...) {}
                break;
            }
            
            case 10: { // Test clear() behavior on different types
                Json::Value values_to_clear[] = {
                    Json::Value(), // null
                    Json::Value(true), // bool
                    Json::Value(42), // int
                    Json::Value(3.14), // double
                    Json::Value("test"), // string
                    Json::Value(Json::arrayValue), // array
                    Json::Value(Json::objectValue) // object
                };
                
                for (auto& val : values_to_clear) {
                    try {
                        Json::ValueType type_before = val.type();
                        Json::ArrayIndex size_before = val.size();
                        bool empty_before = val.empty();
                        
                        val.clear();
                        
                        Json::ValueType type_after = val.type();
                        Json::ArrayIndex size_after = val.size();
                        bool empty_after = val.empty();
                        
                        // Check if type is preserved and content cleared
                        
                    } catch (...) {}
                }
                break;
            }
            
            case 11: { // Test all operations in sequence
                for (auto& value : test_values) {
                    try {
                        // Complete type check sequence
                        Json::ValueType type = value.type();
                        bool all_type_checks[] = {
                            value.isNull(),
                            value.isBool(), 
                            value.isInt(),
                            value.isInt64(),
                            value.isUInt(),
                            value.isUInt64(),
                            value.isIntegral(),
                            value.isDouble(),
                            value.isNumeric(),
                            value.isString(),
                            value.isArray(),
                            value.isObject()
                        };
                        
                        // Size and empty operations
                        Json::ArrayIndex size_val = value.size();
                        bool empty_val = value.empty();
                        
                        // Boolean conversion
                        bool bool_val = value.asBool();
                        bool explicit_bool = static_cast<bool>(value);
                        
                        // Create copy and clear
                        Json::Value copy = value;
                        copy.clear();
                        
                        // Check copy state
                        Json::ArrayIndex copy_size = copy.size();
                        bool copy_empty = copy.empty();
                        Json::ValueType copy_type = copy.type();
                        
                    } catch (...) {}
                }
                break;
            }
        }
        
    } catch (...) {
        // Catch all exceptions to prevent fuzzer crashes
    }
    
    return 0;
}