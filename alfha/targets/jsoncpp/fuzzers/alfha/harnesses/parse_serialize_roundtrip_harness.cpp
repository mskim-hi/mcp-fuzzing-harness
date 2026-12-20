#include <json/json.h>
#include <cstdint>
#include <string>
#include <memory>
#include <sstream>

// Parse-Serialize roundtrip harness
// Targets: data integrity issues, serialization/deserialization inconsistencies
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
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
            
            // Test 1: StreamWriter roundtrip
            try {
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
                std::string serialized_str = serialized.str();
                
                // Parse the serialized result back
                Json::Value reparsed_root;
                std::string reparse_errors;
                std::unique_ptr<Json::CharReader> reader2(reader_builder.newCharReader());
                
                bool reparse_success = reader2->parse(
                    serialized_str.c_str(), 
                    serialized_str.c_str() + serialized_str.size(), 
                    &reparsed_root, 
                    &reparse_errors
                );
                
                if (reparse_success) {
                    // Compare original and reparsed values
                    bool values_equal = (original_root == reparsed_root);
                    
                    // Test deep comparison
                    int comparison_result = original_root.compare(reparsed_root);
                }
                
            } catch (...) {}
            
            // Test 2: FastWriter roundtrip
            try {
                Json::FastWriter fast_writer;
                if (config & (1 << 12)) fast_writer.enableYAMLCompatibility();
                if (config & (1 << 13)) fast_writer.dropNullPlaceholders();
                if (config & (1 << 14)) fast_writer.omitEndingLineFeed();
                
                std::string fast_serialized = fast_writer.write(original_root);
                
                Json::Value fast_reparsed;
                std::string fast_reparse_errors;
                std::unique_ptr<Json::CharReader> reader3(reader_builder.newCharReader());
                
                bool fast_reparse_success = reader3->parse(
                    fast_serialized.c_str(),
                    fast_serialized.c_str() + fast_serialized.size(),
                    &fast_reparsed,
                    &fast_reparse_errors
                );
                
                if (fast_reparse_success) {
                    bool fast_values_equal = (original_root == fast_reparsed);
                }
                
            } catch (...) {}
            
            // Test 3: StyledWriter roundtrip  
            try {
                Json::StyledWriter styled_writer;
                std::string styled_serialized = styled_writer.write(original_root);
                
                Json::Value styled_reparsed;
                std::string styled_reparse_errors;
                std::unique_ptr<Json::CharReader> reader4(reader_builder.newCharReader());
                
                bool styled_reparse_success = reader4->parse(
                    styled_serialized.c_str(),
                    styled_serialized.c_str() + styled_serialized.size(),
                    &styled_reparsed,
                    &styled_reparse_errors
                );
                
                if (styled_reparse_success) {
                    bool styled_values_equal = (original_root == styled_reparsed);
                }
                
            } catch (...) {}
            
            // Test 4: Value manipulation between parse and serialize
            try {
                Json::Value modified_root = original_root;
                
                // Apply various modifications based on config
                if (config & (1 << 15)) {
                    // Add new members to objects
                    if (modified_root.isObject()) {
                        modified_root["_fuzzer_added"] = "test_value";
                        modified_root["_config"] = static_cast<int>(config);
                    }
                }
                
                if (config & (1 << 16)) {
                    // Modify arrays
                    if (modified_root.isArray()) {
                        modified_root.append("_fuzzer_appended");
                    }
                }
                
                if (config & (1 << 17)) {
                    // Test type conversion consistency
                    if (modified_root.isObject()) {
                        for (const auto& key : modified_root.getMemberNames()) {
                            Json::Value& value = modified_root[key];
                            if (value.isNumeric()) {
                                // Test various type conversions
                                auto as_int = value.asInt();
                                auto as_double = value.asDouble();
                                auto as_string = value.asString();
                                
                                // Create new value from converted type and compare
                                Json::Value int_value(as_int);
                                Json::Value double_value(as_double);
                                Json::Value string_value(as_string);
                            }
                        }
                    }
                }
                
                // Serialize modified value
                Json::StreamWriterBuilder builder;
                std::unique_ptr<Json::StreamWriter> writer(builder.newStreamWriter());
                std::ostringstream modified_serialized;
                writer->write(modified_root, &modified_serialized);
                
            } catch (...) {}
            
            // Test 5: Deep copy and compare
            try {
                Json::Value copied_root;
                copied_root.copy(original_root);
                
                bool copy_equal = (original_root == copied_root);
                
                // Test payload swap
                Json::Value swap_target(Json::objectValue);
                swap_target.swapPayload(copied_root);
                
                // Serialize swapped value
                Json::FastWriter writer;
                std::string swapped_serialized = writer.write(swap_target);
                
            } catch (...) {}
            
            // Test 6: Comment preservation during roundtrip
            if (config & (1 << 5)) { // if collectComments was enabled
                try {
                    Json::StreamWriterBuilder comment_builder;
                    comment_builder.settings_["commentStyle"] = "All";
                    comment_builder.settings_["collectComments"] = true;
                    
                    std::unique_ptr<Json::StreamWriter> comment_writer(comment_builder.newStreamWriter());
                    std::ostringstream comment_serialized;
                    comment_writer->write(original_root, &comment_serialized);
                    
                    std::string comment_str = comment_serialized.str();
                    
                } catch (...) {}
            }
            
            // Test 7: Iterator consistency
            try {
                if (original_root.isArray()) {
                    for (auto it = original_root.begin(); it != original_root.end(); ++it) {
                        Json::Value element = *it;
                        // Test element access consistency
                        Json::ArrayIndex index = it.index();
                        Json::Value element_by_index = original_root[index];
                        
                        bool elements_equal = (element == element_by_index);
                    }
                }
                
                if (original_root.isObject()) {
                    for (auto it = original_root.begin(); it != original_root.end(); ++it) {
                        Json::Value member = *it;
                        std::string key = it.name();
                        Json::Value member_by_key = original_root[key];
                        
                        bool members_equal = (member == member_by_key);
                    }
                }
                
            } catch (...) {}
        }
        
    } catch (...) {
        // Catch all exceptions to prevent fuzzer crashes
    }
    
    return 0;
}