#include <json/json.h>
#include <cstdint>
#include <string>
#include <memory>

// Error handling and information leak vulnerability harness
// Targets: Reader::getFormattedErrorMessages, Reader::pushError
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    try {
        uint32_t config = *reinterpret_cast<const uint32_t*>(data);
        const char* json_data = reinterpret_cast<const char*>(data + 4);
        size_t json_size = size - 4;
        
        // Test case selection
        uint8_t test_mode = config & 0xFF;
        
        switch (test_mode % 8) {
            case 0: { // Test Reader error message formatting
                Json::Reader reader;
                Json::Value root;
                
                // Try to parse potentially malformed JSON to generate errors
                std::string malformed_json(json_data, json_size);
                
                try {
                    // Parse will likely fail and generate error messages
                    reader.parse(malformed_json, root);
                    
                    // Test formatted error message generation (potential info leak)
                    std::string formatted_errors = reader.getFormattedErrorMessages();
                    
                    // Test structured errors
                    auto structured_errors = reader.getStructuredErrors();
                    
                    // Test good() state after errors
                    bool is_good = reader.good();
                    
                } catch (...) {}
                break;
            }
            
            case 1: { // Test Reader::pushError with various messages
                Json::Reader reader;
                Json::Value root;
                
                // Create a base value for error context
                if (json_size > 0) {
                    std::string base_json(json_data, std::min(json_size, size_t(100)));
                    reader.parse(base_json, root);
                }
                
                // Test pushing various error messages (potential injection)
                if (json_size > 4) {
                    std::string error_msg(json_data + 4, std::min(json_size - 4, size_t(1000)));
                    
                    try {
                        // Test pushError with potentially malicious messages
                        bool push_result1 = reader.pushError(root, error_msg);
                        
                        // Test pushError with extra context
                        if (json_size > 8) {
                            std::string extra_msg(json_data + 8, std::min(json_size - 8, size_t(500)));
                            Json::Value extra_value(extra_msg);
                            bool push_result2 = reader.pushError(root, error_msg, extra_value);
                        }
                        
                        // Retrieve formatted errors (potential format string issues)
                        std::string all_errors = reader.getFormattedErrorMessages();
                        
                    } catch (...) {}
                }
                break;
            }
            
            case 2: { // Test error message with control characters
                Json::Reader reader;
                Json::Value root;
                
                // Create error messages with control characters and special sequences
                std::string control_msg;
                for (size_t i = 0; i < json_size && i < 200; i++) {
                    uint8_t byte = data[i];
                    
                    // Add various control characters that might cause issues
                    if (byte % 10 == 0) control_msg += "\x00"; // Null
                    else if (byte % 10 == 1) control_msg += "\x01\x02\x03"; // Control chars
                    else if (byte % 10 == 2) control_msg += "\n\r\t"; // Newlines/tabs
                    else if (byte % 10 == 3) control_msg += "%s%p%x%n"; // Format specifiers
                    else if (byte % 10 == 4) control_msg += "\\x41\\x42"; // Escape sequences
                    else if (byte % 10 == 5) control_msg += "\xff\xfe\xfd"; // High bytes
                    else control_msg += static_cast<char>(byte & 0x7F); // Safe ASCII
                }
                
                try {
                    // Parse some base JSON
                    reader.parse("{\"test\":invalid}", root);
                    
                    // Push error with control characters
                    reader.pushError(root, control_msg);
                    
                    // Get formatted errors (test for proper escaping)
                    std::string formatted = reader.getFormattedErrorMessages();
                    
                } catch (...) {}
                break;
            }
            
            case 3: { // Test error accumulation and memory usage
                Json::Reader reader;
                Json::Value root;
                
                // Create many small errors to test memory management
                int error_count = (config >> 8) & 0xFF;
                error_count = error_count % 100; // Limit to prevent OOM
                
                try {
                    for (int i = 0; i < error_count; i++) {
                        if (i * 10 < json_size) {
                            std::string error_msg;
                            size_t msg_len = std::min(size_t(20), json_size - i * 10);
                            if (msg_len > 0) {
                                error_msg = std::string(json_data + i * 10, msg_len);
                                reader.pushError(root, "Error " + std::to_string(i) + ": " + error_msg);
                            }
                        }
                    }
                    
                    // Test retrieval of accumulated errors
                    std::string all_errors = reader.getFormattedErrorMessages();
                    auto structured = reader.getStructuredErrors();
                    
                } catch (...) {}
                break;
            }
            
            case 4: { // Test error messages with Unicode and encoding issues
                Json::Reader reader;
                Json::Value root;
                
                // Create error messages with various Unicode sequences
                std::string unicode_msg;
                for (size_t i = 0; i < json_size && i < 100; i += 2) {
                    uint16_t code_point = 0;
                    if (i + 1 < json_size) {
                        code_point = (static_cast<uint16_t>(data[i]) << 8) | data[i + 1];
                    }
                    
                    // Add various Unicode patterns
                    if (code_point % 5 == 0) {
                        unicode_msg += "\xC0\x80"; // Overlong encoding
                    } else if (code_point % 5 == 1) {
                        unicode_msg += "\xED\xA0\x80"; // High surrogate
                    } else if (code_point % 5 == 2) {
                        unicode_msg += "\xF4\x90\x80\x80"; // Invalid code point
                    } else if (code_point % 5 == 3) {
                        unicode_msg += "\xE2\x80\x8E"; // Left-to-right mark
                    } else {
                        // Valid UTF-8
                        if (code_point < 0x80) {
                            unicode_msg += static_cast<char>(code_point);
                        } else if (code_point < 0x800) {
                            unicode_msg += static_cast<char>(0xC0 | (code_point >> 6));
                            unicode_msg += static_cast<char>(0x80 | (code_point & 0x3F));
                        }
                    }
                }
                
                try {
                    reader.parse("invalid", root);
                    reader.pushError(root, unicode_msg);
                    
                    std::string formatted = reader.getFormattedErrorMessages();
                    
                } catch (...) {}
                break;
            }
            
            case 5: { // Test error context with complex Value objects
                Json::Reader reader;
                Json::Value root;
                
                // Create complex Value objects for error context
                Json::Value complex_value(Json::objectValue);
                
                // Add various types to the complex value
                if (json_size > 0) {
                    complex_value["string"] = std::string(json_data, std::min(json_size, size_t(50)));
                }
                if (json_size > 4) {
                    complex_value["number"] = *reinterpret_cast<const uint32_t*>(data);
                }
                
                Json::Value array_value(Json::arrayValue);
                for (size_t i = 0; i < json_size && i < 10; i++) {
                    array_value.append(static_cast<int>(data[i]));
                }
                complex_value["array"] = array_value;
                
                try {
                    // Parse invalid JSON to generate base error
                    reader.parse("{", root);
                    
                    // Push errors with complex context objects
                    if (json_size > 8) {
                        std::string msg(json_data + 8, std::min(json_size - 8, size_t(100)));
                        reader.pushError(complex_value, msg);
                        reader.pushError(array_value, msg, complex_value);
                    }
                    
                    // Test formatted output with complex objects
                    std::string formatted = reader.getFormattedErrorMessages();
                    auto structured = reader.getStructuredErrors();
                    
                } catch (...) {}
                break;
            }
            
            case 6: { // Test deprecated getFormatedErrorMessages (typo version)
                Json::Reader reader;
                Json::Value root;
                
                try {
                    // Parse malformed JSON
                    std::string bad_json(json_data, json_size);
                    reader.parse(bad_json, root);
                    
                    // Test both versions of error message methods
                    #pragma GCC diagnostic push
                    #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
                    std::string formatted_typo = reader.getFormatedErrorMessages(); // Deprecated version
                    #pragma GCC diagnostic pop
                    
                    std::string formatted_correct = reader.getFormattedErrorMessages();
                    
                    // Both should return the same result
                    bool same_result = (formatted_typo == formatted_correct);
                    
                } catch (...) {}
                break;
            }
            
            case 7: { // Test error state persistence and reset
                Json::Reader reader;
                Json::Value root1, root2;
                
                try {
                    // Generate errors with first parse
                    reader.parse("invalid1", root1);
                    std::string errors1 = reader.getFormattedErrorMessages();
                    
                    // Generate more errors with second parse  
                    reader.parse("invalid2", root2);
                    std::string errors2 = reader.getFormattedErrorMessages();
                    
                    // Test if errors accumulate or reset
                    bool good_state = reader.good();
                    
                    // Test with valid JSON to see if state resets
                    bool success = reader.parse("{\"valid\":true}", root1);
                    std::string errors3 = reader.getFormattedErrorMessages();
                    bool final_good = reader.good();
                    
                } catch (...) {}
                break;
            }
        }
        
    } catch (...) {
        // Catch all exceptions to prevent fuzzer crashes
    }
    
    return 0;
}