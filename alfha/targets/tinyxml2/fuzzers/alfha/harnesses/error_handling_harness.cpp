#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Create potentially malformed XML from fuzzer input
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    
    // 1. Test error handling with various malformed XML inputs
    {
        // Parse the input which will likely cause errors
        tinyxml2::XMLError result = doc.Parse(xml_content.c_str());
        
        // Test error reporting functions - potential information disclosure
        if (doc.Error()) {
            // Test ErrorStr - might contain sensitive information or cause buffer issues
            const char* error_str = doc.ErrorStr();
            if (error_str) {
                // Test accessing error string - potential buffer overread
                size_t error_len = strlen(error_str);
                
                // Test if error string contains user input (information disclosure)
                if (error_len > 0) {
                    volatile char first_char = error_str[0];
                    if (error_len > 1) {
                        volatile char last_char = error_str[error_len - 1];
                    }
                    
                    // Check for potential format string vulnerabilities
                    // if error_str contains user input without proper escaping
                    for (size_t i = 0; i < error_len && i < 100; ++i) {
                        if (error_str[i] == '%' && i + 1 < error_len) {
                            // Found potential format specifier
                            volatile char format_char = error_str[i + 1];
                        }
                    }
                }
            }
            
            // Test ErrorName - potential buffer issues
            const char* error_name = doc.ErrorName();
            if (error_name) {
                volatile size_t name_len = strlen(error_name);
            }
            
            // Test static ErrorIDToName function
            for (int error_id = 0; error_id <= 20; ++error_id) {
                const char* id_name = tinyxml2::XMLDocument::ErrorIDToName(
                    static_cast<tinyxml2::XMLError>(error_id)
                );
                if (id_name) {
                    volatile size_t id_name_len = strlen(id_name);
                }
            }
            
            // Test ErrorLineNum - potential integer issues
            int error_line = doc.ErrorLineNum();
            if (error_line < 0) {
                // Negative line number might indicate integer overflow
                volatile int test_line = error_line + 1;
            }
            
            // Test PrintError - potential output injection
            // Note: This writes to stdout, which in fuzzing context should be safe
            // but we test it to ensure no crashes
            doc.PrintError();
        }
    }
    
    // 2. Test error state manipulation
    {
        // Test ClearError function
        doc.ClearError();
        
        // After clearing, error state should be reset
        bool has_error = doc.Error();
        tinyxml2::XMLError error_id = doc.ErrorID();
        const char* cleared_str = doc.ErrorStr();
        int cleared_line = doc.ErrorLineNum();
        
        // Test if clearing properly resets all error state
        if (has_error || error_id != tinyxml2::XML_SUCCESS) {
            // Error state wasn't properly cleared
            volatile bool error_state = has_error;
        }
    }
    
    // 3. Test error conditions with specific malformed constructs
    {
        std::vector<std::string> error_inducing_xml;
        
        // Malformed XML that should trigger different error types
        error_inducing_xml.push_back("<root><unclosed>");
        error_inducing_xml.push_back("<root attr=\"unclosed></root>");
        error_inducing_xml.push_back("<<<invalid>>>");
        error_inducing_xml.push_back("<root>invalid&entity;</root>");
        error_inducing_xml.push_back("<?xml version=\"1.0\"?><root></wrong>");
        error_inducing_xml.push_back("<root><![CDATA[unclosed");
        error_inducing_xml.push_back("<root><!--unclosed comment");
        error_inducing_xml.push_back("<!DOCTYPE root [<!ENTITY bad \"" + xml_content + "\">]><root>&bad;</root>");
        
        // Mix fuzzer input with known problematic patterns
        std::string mixed_error = "<root attr=\"" + xml_content + "\">";
        mixed_error += xml_content;
        mixed_error += "</wrong>";
        error_inducing_xml.push_back(mixed_error);
        
        for (const auto& error_xml : error_inducing_xml) {
            tinyxml2::XMLDocument error_doc;
            error_doc.Parse(error_xml.c_str());
            
            if (error_doc.Error()) {
                // Test all error reporting functions with each error type
                const char* error_str = error_doc.ErrorStr();
                const char* error_name = error_doc.ErrorName();
                int error_line = error_doc.ErrorLineNum();
                tinyxml2::XMLError error_id = error_doc.ErrorID();
                
                // Test error string safety with specific error types
                if (error_str && error_name) {
                    // Compare error strings for consistency
                    volatile bool strings_exist = (strlen(error_str) > 0 && strlen(error_name) > 0);
                }
                
                // Test error line number bounds
                if (error_line < 1 || error_line > 1000000) {
                    // Suspicious line number - might indicate overflow
                    volatile int line_test = error_line;
                }
                
                error_doc.ClearError();
                
                // Test that error is properly cleared
                if (error_doc.Error()) {
                    // ClearError failed to clear the error state
                    volatile bool failed_clear = true;
                }
            }
        }
    }
    
    // 4. Test error handling with extreme inputs
    {
        // Very large line numbers (test integer overflow in error reporting)
        std::string large_xml;
        for (int i = 0; i < 10000; ++i) {
            large_xml += "\n";
        }
        large_xml += "<root>" + xml_content + "</invalid>";
        
        tinyxml2::XMLDocument large_doc;
        large_doc.Parse(large_xml.c_str());
        
        if (large_doc.Error()) {
            int large_line = large_doc.ErrorLineNum();
            if (large_line > 10000 || large_line < 0) {
                // Test line number bounds
                volatile int test_large_line = large_line;
            }
        }
    }
    
    // 5. Test multiple consecutive parse attempts with errors
    {
        tinyxml2::XMLDocument multi_error_doc;
        
        // Parse multiple malformed documents in sequence
        for (size_t i = 0; i < std::min(size_t(10), size / 10); ++i) {
            std::string multi_xml = "<root" + std::to_string(i) + ">";
            multi_xml += std::string(reinterpret_cast<const char*>(data + i), 
                                   std::min(size_t(20), size - i));
            multi_xml += "</wrong" + std::to_string(i) + ">";
            
            multi_error_doc.Parse(multi_xml.c_str());
            
            if (multi_error_doc.Error()) {
                // Test error reporting in sequence
                const char* seq_error = multi_error_doc.ErrorStr();
                if (seq_error) {
                    volatile size_t seq_len = strlen(seq_error);
                }
            }
            
            // Don't clear error, test if subsequent parses overwrite properly
        }
        
        // Final error state test
        if (multi_error_doc.Error()) {
            const char* final_error = multi_error_doc.ErrorStr();
            tinyxml2::XMLError final_id = multi_error_doc.ErrorID();
            
            // Test final error state consistency
            if (final_error && final_id != tinyxml2::XML_SUCCESS) {
                volatile bool consistent_error = true;
            }
        }
    }
    
    return 0;
}