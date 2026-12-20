#include <json/json.h>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include <memory>

// Vulnerability-focused Value manipulation harness
// Targets: type conversion overflows, array bounds, object key handling
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 10) return 0;
    
    try {
        // Parse initial JSON to create base Value
        Json::CharReaderBuilder builder;
        std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
        
        // Use first half of data for JSON parsing
        size_t json_size = size / 2;
        const char* json_data = reinterpret_cast<const char*>(data);
        
        Json::Value root;
        std::string errors;
        
        // Parse base JSON structure
        if (!reader->parse(json_data, json_data + json_size, &root, &errors)) {
            // If parse fails, create synthetic test values
            root = Json::Value(Json::objectValue);
        }
        
        // Use second half for manipulation operations
        const uint8_t* op_data = data + json_size;
        size_t op_size = size - json_size;
        size_t op_index = 0;
        
        while (op_index + 4 < op_size) {
            uint32_t op_code = *reinterpret_cast<const uint32_t*>(op_data + op_index);
            op_index += 4;
            
            switch (op_code % 20) {
                case 0: { // Array access with potential overflow
                    if (op_index + 4 <= op_size) {
                        uint32_t index = *reinterpret_cast<const uint32_t*>(op_data + op_index);
                        op_index += 4;
                        
                        // Test large array indices for integer overflow
                        Json::Value array_val(Json::arrayValue);
                        try {
                            array_val[index] = "overflow_test";
                            auto result = array_val[index];
                        } catch (...) {}
                    }
                    break;
                }
                
                case 1: { // String key access with embedded nulls/long keys
                    if (op_index + 2 <= op_size) {
                        uint16_t key_len = *reinterpret_cast<const uint16_t*>(op_data + op_index);
                        op_index += 2;
                        
                        if (op_index + key_len <= op_size) {
                            // Create potentially malicious key
                            std::string key(reinterpret_cast<const char*>(op_data + op_index), key_len);
                            op_index += key_len;
                            
                            try {
                                root[key] = "test_value";
                                auto result = root[key];
                                root.removeMember(key);
                            } catch (...) {}
                        }
                    }
                    break;
                }
                
                case 2: { // Type conversion stress test - int overflow
                    if (op_index + 8 <= op_size) {
                        uint64_t large_val = *reinterpret_cast<const uint64_t*>(op_data + op_index);
                        op_index += 8;
                        
                        Json::Value test_val(static_cast<Json::Int64>(large_val));
                        try {
                            // Test various type conversions that might overflow
                            auto as_int = test_val.asInt();
                            auto as_uint = test_val.asUInt();
                            auto as_double = test_val.asDouble();
                            auto as_string = test_val.asString();
                        } catch (...) {}
                    }
                    break;
                }
                
                case 3: { // Double precision/special value handling
                    if (op_index + 8 <= op_size) {
                        double test_double = *reinterpret_cast<const double*>(op_data + op_index);
                        op_index += 8;
                        
                        Json::Value double_val(test_double);
                        try {
                            // Test special double values (NaN, Infinity, etc.)
                            auto as_int = double_val.asInt();
                            auto as_string = double_val.asString();
                            auto as_bool = double_val.asBool();
                        } catch (...) {}
                    }
                    break;
                }
                
                case 4: { // Array resize and manipulation
                    if (op_index + 4 <= op_size) {
                        uint32_t new_size = *reinterpret_cast<const uint32_t*>(op_data + op_index);
                        op_index += 4;
                        
                        Json::Value array_val(Json::arrayValue);
                        try {
                            // Test large array resize (potential memory exhaustion)
                            if (new_size < 100000) { // Limit to prevent OOM in fuzzer
                                array_val.resize(new_size);
                                
                                // Test append operations
                                for (int i = 0; i < 10 && op_index < op_size; i++) {
                                    array_val.append(Json::Value(static_cast<int>(op_data[op_index])));
                                    op_index++;
                                }
                            }
                        } catch (...) {}
                    }
                    break;
                }
                
                case 5: { // Object member manipulation
                    if (op_index + 1 <= op_size) {
                        uint8_t key_count = op_data[op_index++];
                        
                        Json::Value obj_val(Json::objectValue);
                        for (int i = 0; i < key_count && i < 50 && op_index < op_size; i++) {
                            std::string key = "key_" + std::to_string(op_data[op_index]);
                            obj_val[key] = Json::Value(static_cast<int>(op_data[op_index]));
                            op_index++;
                            
                            // Test member operations
                            try {
                                bool is_member = obj_val.isMember(key);
                                auto names = obj_val.getMemberNames();
                                obj_val.removeMember(key);
                            } catch (...) {}
                        }
                    }
                    break;
                }
                
                case 6: { // String manipulation with potential buffer issues
                    if (op_index + 2 <= op_size) {
                        uint16_t str_len = *reinterpret_cast<const uint16_t*>(op_data + op_index);
                        op_index += 2;
                        
                        if (op_index + str_len <= op_size && str_len < 10000) {
                            std::string test_str(reinterpret_cast<const char*>(op_data + op_index), str_len);
                            op_index += str_len;
                            
                            Json::Value str_val(test_str);
                            try {
                                // Test string operations
                                auto c_str = str_val.asCString();
                                auto std_str = str_val.asString();
                                
                                const char* begin = nullptr;
                                const char* end = nullptr;
                                str_val.getString(&begin, &end);
                            } catch (...) {}
                        }
                    }
                    break;
                }
                
                case 7: { // Deep nesting stress test
                    Json::Value nested = root;
                    uint8_t depth = (op_index < op_size) ? op_data[op_index++] : 10;
                    depth = depth % 100; // Limit depth
                    
                    try {
                        for (int i = 0; i < depth; i++) {
                            Json::Value new_level(Json::objectValue);
                            new_level["child"] = nested;
                            nested = new_level;
                        }
                        
                        // Try to access deeply nested value
                        Json::Value current = nested;
                        for (int i = 0; i < depth && !current.isNull(); i++) {
                            if (current.isObject() && current.isMember("child")) {
                                current = current["child"];
                            }
                        }
                    } catch (...) {}
                    break;
                }
                
                case 8: { // Array insertion at various positions
                    if (op_index + 8 <= op_size) {
                        uint32_t insert_index = *reinterpret_cast<const uint32_t*>(op_data + op_index);
                        uint32_t insert_value = *reinterpret_cast<const uint32_t*>(op_data + op_index + 4);
                        op_index += 8;
                        
                        Json::Value array_val(Json::arrayValue);
                        try {
                            // Add some initial elements
                            for (int i = 0; i < 5; i++) {
                                array_val.append(i);
                            }
                            
                            // Test insertion at potentially invalid indices
                            array_val.insert(insert_index, Json::Value(static_cast<int>(insert_value)));
                            
                            // Test removal
                            Json::Value removed;
                            array_val.removeIndex(insert_index, &removed);
                        } catch (...) {}
                    }
                    break;
                }
                
                default:
                    op_index++; // Skip unknown operation
                    break;
            }
        }
        
    } catch (...) {
        // Catch any exceptions to prevent fuzzer crashes
    }
    
    return 0;
}