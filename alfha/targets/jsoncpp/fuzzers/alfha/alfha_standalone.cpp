#include <json/json.h>
#include <cstdint>
#include <string>
#include <memory>
#include <sstream>
#include <cstring>
#include <random>

// Combined standalone fuzzer for all JsonCpp vulnerability harnesses
// Combines all individual harnesses into a single libFuzzer binary

// Forward declarations of individual harness functions
namespace alfha_harnesses {

// Parse-Serialize roundtrip harness
int parse_serialize_roundtrip_harness(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    
    try {
        // Configuration from first 4 bytes
        uint32_t config = *reinterpret_cast<const uint32_t*>(data);
        
        const char* json_data = reinterpret_cast<const char*>(data + 4);
        size_t json_size = size - 4;
        
        // Parse input JSON
        Json::CharReaderBuilder reader_builder;
        
        // Configure reader settings
        reader_builder.settings_["allowComments"] = config & (1 << 0);
        reader_builder.settings_["allowTrailingCommas"] = config & (1 << 1);
        reader_builder.settings_["allowSpecialFloats"] = config & (1 << 2);
        reader_builder.settings_["allowNumericKeys"] = config & (1 << 3);
        reader_builder.settings_["allowSingleQuotes"] = config & (1 << 4);
        reader_builder.settings_["collectComments"] = config & (1 << 5);
        
        std::unique_ptr<Json::CharReader> reader(reader_builder.newCharReader());
        
        Json::Value original_root;
        std::string parse_errors;
        
        bool parse_success = reader->parse(json_data, json_data + json_size, &original_root, &parse_errors);
        
        if (parse_success) {
            // Test various writer configurations on the same parsed data
            Json::StreamWriterBuilder writer_builder;
            writer_builder.settings_["indentation"] = (config & (1 << 6)) ? "  " : "";
            writer_builder.settings_["commentStyle"] = (config & (1 << 7)) ? "All" : "None";
            writer_builder.settings_["enableYAMLCompatibility"] = config & (1 << 8);
            writer_builder.settings_["dropNullPlaceholders"] = config & (1 << 9);
            writer_builder.settings_["useSpecialFloats"] = config & (1 << 10);
            writer_builder.settings_["emitUTF8"] = config & (1 << 11);
            
            std::unique_ptr<Json::StreamWriter> writer(writer_builder.newStreamWriter());
            
            std::ostringstream serialized;
            writer->write(original_root, &serialized);
            std::string serialized_json = serialized.str();
            
            // Parse the serialized JSON back
            Json::Value roundtrip_root;
            std::string roundtrip_errors;
            
            bool roundtrip_success = reader->parse(
                serialized_json.c_str(),
                serialized_json.c_str() + serialized_json.size(),
                &roundtrip_root,
                &roundtrip_errors
            );
            
            if (roundtrip_success) {
                // Compare original and roundtrip values
                if (original_root != roundtrip_root) {
                    // Data integrity issue detected - this should not happen
                    // in a robust JSON library
                }
            }
        }
    } catch (...) {
        // Catch any exceptions to prevent crashes during fuzzing
    }
    
    return 0;
}

// Reader edge cases harness
int reader_edge_cases_harness(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    
    try {
        // Create various reader configurations
        Json::CharReaderBuilder builder;
        
        // Test with different settings
        builder.settings_["allowComments"] = data[0] & 1;
        builder.settings_["allowTrailingCommas"] = data[0] & 2;
        builder.settings_["allowDroppedNullPlaceholders"] = data[0] & 4;
        builder.settings_["allowNumericKeys"] = data[0] & 8;
        builder.settings_["allowSingleQuotes"] = data[0] & 16;
        builder.settings_["stackLimit"] = (data[0] & 32) ? 1000 : 100;
        
        std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
        
        const char* json_start = reinterpret_cast<const char*>(data + 1);
        size_t json_size = size - 1;
        
        Json::Value root;
        std::string errors;
        
        // Test parsing
        reader->parse(json_start, json_start + json_size, &root, &errors);
        
        // Test edge cases with truncated input
        if (json_size > 1) {
            reader->parse(json_start, json_start + json_size / 2, &root, &errors);
        }
        
        // Test with single characters
        if (json_size > 0) {
            reader->parse(json_start, json_start + 1, &root, &errors);
        }
        
    } catch (...) {
        // Handle exceptions
    }
    
    return 0;
}

// Value manipulation harness
int value_manipulation_harness(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    
    try {
        // Parse the input to get a starting JSON value
        std::string json_str(reinterpret_cast<const char*>(data), size);
        
        Json::CharReaderBuilder reader_builder;
        std::unique_ptr<Json::CharReader> reader(reader_builder.newCharReader());
        
        Json::Value root;
        std::string errors;
        
        if (reader->parse(json_str.c_str(), json_str.c_str() + json_str.size(), &root, &errors)) {
            // Perform various manipulations
            
            // Test array operations
            if (root.isArray()) {
                Json::Value new_val(Json::ValueType::intValue);
                new_val = 42;
                root.append(new_val);
                
                if (root.size() > 0) {
                    root.removeIndex(0, nullptr);
                }
            }
            
            // Test object operations
            if (root.isObject()) {
                root["test_key"] = "test_value";
                root["number"] = 123;
                root["boolean"] = true;
                root["null_value"] = Json::Value();
                
                // Remove members
                root.removeMember("test_key");
            }
            
            // Test type conversions
            if (root.isConvertibleTo(Json::ValueType::stringValue)) {
                std::string str_val = root.asString();
            }
            
            if (root.isConvertibleTo(Json::ValueType::intValue)) {
                int int_val = root.asInt();
            }
            
            if (root.isConvertibleTo(Json::ValueType::realValue)) {
                double real_val = root.asDouble();
            }
            
            if (root.isConvertibleTo(Json::ValueType::booleanValue)) {
                bool bool_val = root.asBool();
            }
        }
    } catch (...) {
        // Handle exceptions
    }
    
    return 0;
}

// Writer vulnerability harness
int writer_vulnerability_harness(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    
    try {
        // Configuration from first 4 bytes
        uint32_t config = *reinterpret_cast<const uint32_t*>(data);
        
        const char* json_data = reinterpret_cast<const char*>(data + 4);
        size_t json_size = size - 4;
        
        // Parse input
        Json::CharReaderBuilder reader_builder;
        std::unique_ptr<Json::CharReader> reader(reader_builder.newCharReader());
        
        Json::Value root;
        std::string errors;
        
        if (reader->parse(json_data, json_data + json_size, &root, &errors)) {
            // Test various writer configurations that might trigger vulnerabilities
            
            Json::StreamWriterBuilder builder;
            
            // Configure writer with potentially problematic settings
            builder.settings_["commentStyle"] = (config & 1) ? "All" : "None";
            builder.settings_["indentation"] = (config & 2) ? std::string(1000, ' ') : "";
            builder.settings_["enableYAMLCompatibility"] = config & 4;
            builder.settings_["dropNullPlaceholders"] = config & 8;
            builder.settings_["omitEndingLineFeed"] = config & 16;
            builder.settings_["useSpecialFloats"] = config & 32;
            builder.settings_["emitUTF8"] = config & 64;
            
            std::unique_ptr<Json::StreamWriter> writer(builder.newStreamWriter());
            
            // Write to different output streams
            std::ostringstream oss1;
            writer->write(root, &oss1);
            
            std::ostringstream oss2;
            writer->write(root, &oss2);
            
            // Test with very large indentation
            if (config & 128) {
                Json::StreamWriterBuilder large_indent_builder;
                large_indent_builder.settings_["indentation"] = std::string(10000, '\t');
                std::unique_ptr<Json::StreamWriter> large_writer(large_indent_builder.newStreamWriter());
                
                std::ostringstream large_oss;
                large_writer->write(root, &large_oss);
            }
        }
    } catch (...) {
        // Handle exceptions
    }
    
    return 0;
}

// Error handling harness
int error_handling_harness(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    
    try {
        // Test error handling with malformed JSON
        std::string json_str(reinterpret_cast<const char*>(data), size);
        
        Json::CharReaderBuilder builder;
        std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
        
        Json::Value root;
        std::string errors;
        
        // Attempt to parse potentially malformed JSON
        bool success = reader->parse(json_str.c_str(), json_str.c_str() + json_str.size(), &root, &errors);
        
        if (!success) {
            // Check that error message is reasonable
            if (errors.size() > 10000) {
                // Error message too large - potential issue
            }
        }
        
        // Test with various invalid JSON patterns
        std::vector<std::string> invalid_patterns = {
            std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(100))),
            "{" + std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(50))),
            "[" + std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(50))),
            "\"" + std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(50))),
        };
        
        for (const auto& pattern : invalid_patterns) {
            Json::Value temp_root;
            std::string temp_errors;
            reader->parse(pattern.c_str(), pattern.c_str() + pattern.size(), &temp_root, &temp_errors);
        }
        
    } catch (...) {
        // Handle exceptions
    }
    
    return 0;
}

// Value query harness
int value_query_harness(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    
    try {
        std::string json_str(reinterpret_cast<const char*>(data), size);
        
        Json::CharReaderBuilder reader_builder;
        std::unique_ptr<Json::CharReader> reader(reader_builder.newCharReader());
        
        Json::Value root;
        std::string errors;
        
        if (reader->parse(json_str.c_str(), json_str.c_str() + json_str.size(), &root, &errors)) {
            // Test various query operations
            
            // Type checks
            root.isNull();
            root.isBool();
            root.isInt();
            root.isInt64();
            root.isUInt();
            root.isUInt64();
            root.isIntegral();
            root.isDouble();
            root.isNumeric();
            root.isString();
            root.isArray();
            root.isObject();
            
            // Size and access operations
            if (root.isArray() || root.isObject()) {
                auto size = root.size();
                
                if (size > 0) {
                    // Array access
                    if (root.isArray()) {
                        auto first = root[0];
                        auto last = root[size - 1];
                        
                        // Test out-of-bounds access
                        auto oob = root[size * 2];
                    }
                    
                    // Object access
                    if (root.isObject()) {
                        auto members = root.getMemberNames();
                        for (const auto& member : members) {
                            auto value = root[member];
                            auto has_member = root.isMember(member);
                        }
                        
                        // Test with non-existent keys
                        auto nonexistent = root["__nonexistent_key__"];
                    }
                }
            }
            
            // Conversion operations
            if (root.isConvertibleTo(Json::ValueType::stringValue)) {
                auto str = root.asString();
            }
            if (root.isConvertibleTo(Json::ValueType::intValue)) {
                auto i = root.asInt();
            }
            if (root.isConvertibleTo(Json::ValueType::realValue)) {
                auto d = root.asDouble();
            }
            if (root.isConvertibleTo(Json::ValueType::booleanValue)) {
                auto b = root.asBool();
            }
        }
    } catch (...) {
        // Handle exceptions
    }
    
    return 0;
}

} // namespace alfha_harnesses

// Main libFuzzer entry point
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    
    // Use first byte to select which harness to run
    uint8_t harness_selector = data[0] % 6;
    
    // Skip the selector byte
    const uint8_t* harness_data = data + 1;
    size_t harness_size = size - 1;
    
    switch (harness_selector) {
        case 0:
            return alfha_harnesses::parse_serialize_roundtrip_harness(harness_data, harness_size);
        case 1:
            return alfha_harnesses::reader_edge_cases_harness(harness_data, harness_size);
        case 2:
            return alfha_harnesses::value_manipulation_harness(harness_data, harness_size);
        case 3:
            return alfha_harnesses::writer_vulnerability_harness(harness_data, harness_size);
        case 4:
            return alfha_harnesses::error_handling_harness(harness_data, harness_size);
        case 5:
            return alfha_harnesses::value_query_harness(harness_data, harness_size);
        default:
            return alfha_harnesses::parse_serialize_roundtrip_harness(harness_data, harness_size);
    }
}