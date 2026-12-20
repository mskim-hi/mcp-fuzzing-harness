#include <json/json.h>
#include <cstdint>
#include <string>
#include <memory>
#include <sstream>

// Advanced Reader harness targeting parsing edge cases and vulnerabilities
// Focuses on: Unicode handling, number parsing, structure limits, error conditions
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    
    try {
        // Extract configuration from first 4 bytes
        uint32_t config = *reinterpret_cast<const uint32_t*>(data);
        
        // Use remaining data for JSON parsing
        const char* json_data = reinterpret_cast<const char*>(data + 4);
        size_t json_size = size - 4;
        
        // Test case selection
        uint8_t test_mode = config & 0xFF;
        
        switch (test_mode % 12) {
            case 0: { // CharReader with extreme settings combinations
                Json::CharReaderBuilder builder;
                
                // Configure all settings based on config bits
                builder.settings_["collectComments"] = config & (1 << 8);
                builder.settings_["allowComments"] = config & (1 << 9);
                builder.settings_["allowTrailingCommas"] = config & (1 << 10);
                builder.settings_["strictRoot"] = config & (1 << 11);
                builder.settings_["allowDroppedNullPlaceholders"] = config & (1 << 12);
                builder.settings_["allowNumericKeys"] = config & (1 << 13);
                builder.settings_["allowSingleQuotes"] = config & (1 << 14);
                builder.settings_["failIfExtra"] = config & (1 << 15);
                builder.settings_["rejectDupKeys"] = config & (1 << 16);
                builder.settings_["allowSpecialFloats"] = config & (1 << 17);
                builder.settings_["skipBom"] = config & (1 << 18);
                
                // Set potentially problematic stack limit
                builder.settings_["stackLimit"] = (config >> 19) & 0xFFF;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    bool success = reader->parse(json_data, json_data + json_size, &root, &errors);
                    
                    // Test structured error retrieval
                    auto structured_errors = reader->getStructuredErrors();
                } catch (...) {}
                break;
            }
            
            case 1: { // Legacy Reader with deprecated interface
                Json::Features features;
                features.allowComments_ = config & 0x1;
                features.strictRoot_ = config & 0x2;
                features.allowDroppedNullPlaceholders_ = config & 0x4;
                features.allowNumericKeys_ = config & 0x8;
                
                Json::Reader reader(features);
                
                try {
                    Json::Value root;
                    std::string json_str(json_data, json_size);
                    
                    bool success = reader.parse(json_str, root, config & 0x100);
                    
                    // Test error reporting
                    auto errors = reader.getFormattedErrorMessages();
                    auto structured = reader.getStructuredErrors();
                    bool good = reader.good();
                } catch (...) {}
                break;
            }
            
            case 2: { // Stream parsing with various stream conditions
                try {
                    std::string json_str(json_data, json_size);
                    std::istringstream input_stream(json_str);
                    
                    Json::CharReaderBuilder builder;
                    Json::Value root;
                    std::string errors;
                    
                    bool success = Json::parseFromStream(builder, input_stream, &root, &errors);
                    
                    // Test stream operator
                    input_stream.clear();
                    input_stream.seekg(0);
                    Json::Value root2;
                    input_stream >> root2;
                } catch (...) {}
                break;
            }
            
            case 3: { // Unicode and encoding stress tests
                // Create test strings with various Unicode scenarios
                std::string test_json = "{\n";
                
                // Add BOM if requested
                if (config & 0x1) {
                    test_json = "\xEF\xBB\xBF" + test_json;
                }
                
                // Add various Unicode escape sequences
                test_json += "\"unicode_test\": \"";
                for (size_t i = 0; i < json_size && i < 100; i++) {
                    uint8_t byte = data[4 + i];
                    if (byte < 32 || byte > 126) {
                        // Convert to Unicode escape
                        char escape[8];
                        snprintf(escape, sizeof(escape), "\\u%04x", byte);
                        test_json += escape;
                    } else {
                        test_json += static_cast<char>(byte);
                    }
                }
                test_json += "\",\n";
                
                // Add high Unicode code points
                test_json += "\"high_unicode\": \"\\uD800\\uDC00\\uDBFF\\uDFFF\",\n";
                test_json += "\"invalid_unicode\": \"\\uD800\\uD800\",\n";
                test_json += "\"mixed\": \"Normal\\u0000Null\\u001FControl\\u007FDel\"\n}";
                
                Json::CharReaderBuilder builder;
                builder.settings_["skipBom"] = config & 0x2;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(test_json.c_str(), test_json.c_str() + test_json.size(), &root, &errors);
                } catch (...) {}
                break;
            }
            
            case 4: { // Number parsing edge cases
                std::string number_json = "{\n";
                
                // Add various problematic number formats
                number_json += "\"large_int\": 9223372036854775807,\n";
                number_json += "\"overflow_int\": 99999999999999999999999999999,\n";
                number_json += "\"negative_large\": -9223372036854775808,\n";
                number_json += "\"scientific\": 1.23456789e+308,\n";
                number_json += "\"small_scientific\": 1.23456789e-308,\n";
                number_json += "\"zero_variants\": [0, -0, 0.0, -0.0],\n";
                
                if (config & 0x1) {
                    number_json += "\"special_floats\": [NaN, Infinity, -Infinity],\n";
                }
                
                // Add fuzzer-provided number
                if (json_size > 0) {
                    number_json += "\"fuzzer_number\": \"";
                    for (size_t i = 0; i < json_size && i < 50; i++) {
                        char c = static_cast<char>(data[4 + i]);
                        if ((c >= '0' && c <= '9') || c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                            number_json += c;
                        }
                    }
                    number_json += "\"\n";
                }
                
                number_json += "}";
                
                Json::CharReaderBuilder builder;
                builder.settings_["allowSpecialFloats"] = config & 0x1;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(number_json.c_str(), number_json.c_str() + number_json.size(), &root, &errors);
                } catch (...) {}
                break;
            }
            
            case 5: { // Comment parsing vulnerabilities
                std::string comment_json;
                
                if (config & 0x1) { // C-style comments
                    comment_json = "/* Comment with ";
                    for (size_t i = 0; i < json_size && i < 100; i++) {
                        comment_json += static_cast<char>(data[4 + i]);
                    }
                    comment_json += " */ {\"key\": \"value\"}";
                }
                
                if (config & 0x2) { // C++-style comments
                    comment_json = "// Line comment with ";
                    for (size_t i = 0; i < json_size && i < 50; i++) {
                        char c = static_cast<char>(data[4 + i]);
                        if (c != '\n' && c != '\r') {
                            comment_json += c;
                        }
                    }
                    comment_json += "\n{\"key\": \"value\"}";
                }
                
                if (config & 0x4) { // Nested comments
                    comment_json = "{/* outer /* inner */ comment */ \"key\": \"value\"}";
                }
                
                Json::CharReaderBuilder builder;
                builder.settings_["allowComments"] = true;
                builder.settings_["collectComments"] = config & 0x8;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(comment_json.c_str(), comment_json.c_str() + comment_json.size(), &root, &errors);
                } catch (...) {}
                break;
            }
            
            case 6: { // Stack overflow via deep nesting
                std::string deep_json = "";
                int depth = (config & 0xFF) % 50; // Limit depth to prevent fuzzer OOM
                
                // Create deeply nested arrays
                for (int i = 0; i < depth; i++) {
                    deep_json += "[";
                }
                deep_json += "null";
                for (int i = 0; i < depth; i++) {
                    deep_json += "]";
                }
                
                Json::CharReaderBuilder builder;
                builder.settings_["stackLimit"] = (config >> 8) & 0xFF;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(deep_json.c_str(), deep_json.c_str() + deep_json.size(), &root, &errors);
                } catch (...) {}
                break;
            }
            
            case 7: { // String parsing with escape sequences
                std::string string_json = "{\"test\": \"";
                
                // Add various escape sequences
                for (size_t i = 0; i < json_size && i < 200; i++) {
                    uint8_t byte = data[4 + i];
                    switch (byte % 10) {
                        case 0: string_json += "\\n"; break;
                        case 1: string_json += "\\r"; break;
                        case 2: string_json += "\\t"; break;
                        case 3: string_json += "\\\""; break;
                        case 4: string_json += "\\\\"; break;
                        case 5: string_json += "\\/"; break;
                        case 6: string_json += "\\b"; break;
                        case 7: string_json += "\\f"; break;
                        case 8: 
                            string_json += "\\u";
                            for (int j = 0; j < 4; j++) {
                                string_json += "0123456789abcdef"[byte % 16];
                            }
                            break;
                        case 9:
                            if (byte >= 32 && byte < 127 && byte != '"' && byte != '\\') {
                                string_json += static_cast<char>(byte);
                            }
                            break;
                    }
                }
                
                string_json += "\"}";
                
                Json::CharReaderBuilder builder;
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(string_json.c_str(), string_json.c_str() + string_json.size(), &root, &errors);
                } catch (...) {}
                break;
            }
            
            default: { // Raw fuzzer input parsing with various configurations
                Json::CharReaderBuilder builder;
                
                // Randomize settings based on config
                for (int i = 0; i < 11; i++) {
                    bool setting_value = (config >> (8 + i)) & 1;
                    switch (i) {
                        case 0: builder.settings_["collectComments"] = setting_value; break;
                        case 1: builder.settings_["allowComments"] = setting_value; break;
                        case 2: builder.settings_["allowTrailingCommas"] = setting_value; break;
                        case 3: builder.settings_["strictRoot"] = setting_value; break;
                        case 4: builder.settings_["allowDroppedNullPlaceholders"] = setting_value; break;
                        case 5: builder.settings_["allowNumericKeys"] = setting_value; break;
                        case 6: builder.settings_["allowSingleQuotes"] = setting_value; break;
                        case 7: builder.settings_["failIfExtra"] = setting_value; break;
                        case 8: builder.settings_["rejectDupKeys"] = setting_value; break;
                        case 9: builder.settings_["allowSpecialFloats"] = setting_value; break;
                        case 10: builder.settings_["skipBom"] = setting_value; break;
                    }
                }
                
                try {
                    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
                    Json::Value root;
                    std::string errors;
                    
                    reader->parse(json_data, json_data + json_size, &root, &errors);
                } catch (...) {}
                break;
            }
        }
        
    } catch (...) {
        // Catch all exceptions to prevent fuzzer crashes
    }
    
    return 0;
}