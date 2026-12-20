#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <climits>
#include <unistd.h>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Split input for different testing scenarios
    size_t split1 = size / 4;
    size_t split2 = size / 2;
    size_t split3 = (3 * size) / 4;
    
    // Create element and attribute names from fuzzer input
    std::string element_name;
    std::string attr_name;
    std::string attr_value;
    std::string text_content;
    
    if (split1 > 0) {
        element_name = std::string(reinterpret_cast<const char*>(data), split1);
        // Sanitize element name
        for (char& c : element_name) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' || c == '/') {
                c = '_';
            }
        }
        if (element_name.empty() || (element_name[0] >= '0' && element_name[0] <= '9')) {
            element_name = "fuzz_elem";
        }
    } else {
        element_name = "test";
    }
    
    if (split2 > split1) {
        attr_name = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
        // Sanitize attribute name
        for (char& c : attr_name) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' || c == '=' || c == '/') {
                c = '_';
            }
        }
        if (attr_name.empty() || (attr_name[0] >= '0' && attr_name[0] <= '9')) {
            attr_name = "fuzz_attr";
        }
    } else {
        attr_name = "attr";
    }
    
    if (split3 > split2) {
        attr_value = std::string(reinterpret_cast<const char*>(data + split2), split3 - split2);
    }
    
    if (size > split3) {
        text_content = std::string(reinterpret_cast<const char*>(data + split3), size - split3);
    }
    
    // Test XMLPrinter vulnerability scenarios
    
    // 1. Test basic XMLPrinter operations with potentially malicious input
    {
        tinyxml2::XMLPrinter printer;
        
        // Test OpenElement with potentially dangerous names
        printer.OpenElement(element_name.c_str());
        
        // Test various PushAttribute overloads with edge case values
        printer.PushAttribute(attr_name.c_str(), attr_value.c_str());
        
        // Test numeric attribute values that might cause overflow
        if (!attr_value.empty()) {
            try {
                // Test integer attributes with potential overflow values
                long long int_val = std::strtoll(attr_value.c_str(), nullptr, 10);
                if (int_val >= INT_MIN && int_val <= INT_MAX) {
                    printer.PushAttribute("int_attr", static_cast<int>(int_val));
                }
                
                unsigned long uint_val = std::strtoul(attr_value.c_str(), nullptr, 10);
                if (uint_val <= UINT_MAX) {
                    printer.PushAttribute("uint_attr", static_cast<unsigned>(uint_val));
                }
                
                // Test 64-bit values
                long long int64_val = std::strtoll(attr_value.c_str(), nullptr, 10);
                printer.PushAttribute("int64_attr", static_cast<int64_t>(int64_val));
                
                unsigned long long uint64_val = std::strtoull(attr_value.c_str(), nullptr, 10);
                printer.PushAttribute("uint64_attr", static_cast<uint64_t>(uint64_val));
                
                // Test floating point values
                double double_val = std::strtod(attr_value.c_str(), nullptr);
                printer.PushAttribute("double_attr", double_val);
                
                float float_val = std::strtof(attr_value.c_str(), nullptr);
                printer.PushAttribute("float_attr", float_val);
                
                // Test boolean values
                bool bool_val = (attr_value == "true" || attr_value == "1");
                printer.PushAttribute("bool_attr", bool_val);
            } catch (...) {
                // Ignore conversion errors
            }
        }
        
        // Test nested elements
        if (!text_content.empty()) {
            printer.OpenElement("nested");
            
            // Test text content that might contain special characters
            // This tests PrintString internally
            printer.PushAttribute("text_attr", text_content.c_str());
            
            printer.CloseElement();
        }
        
        printer.CloseElement();
        
        // Test CStr and CStrSize - potential buffer overflow
        const char* result = printer.CStr();
        if (result) {
            size_t result_size = printer.CStrSize();
            // Test if reported size matches actual string length
            size_t actual_len = strlen(result);
            
            // Test accessing the buffer at boundaries
            if (result_size > 0) {
                volatile char first = result[0];
                if (result_size > 1) {
                    volatile char last = result[result_size - 1];
                }
            }
        }
    }
    
    // 2. Test XMLPrinter with file output (potential file I/O vulnerabilities)
    {
        char temp_filename[] = "/tmp/xmlprinter_fuzz_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            FILE* fp = fdopen(fd, "w");
            if (fp) {
                tinyxml2::XMLPrinter file_printer(fp);
                
                // Test printing to file with malicious content
                file_printer.OpenElement(element_name.c_str());
                file_printer.PushAttribute(attr_name.c_str(), attr_value.c_str());
                
                // Test compact mode
                file_printer.OpenElement("compact", true);
                file_printer.CloseElement(true);
                
                file_printer.CloseElement();
                
                fclose(fp);
            } else {
                close(fd);
            }
            unlink(temp_filename);
        }
    }
    
    // 3. Test XMLPrinter with deeply nested structure (stack overflow test)
    {
        tinyxml2::XMLPrinter deep_printer;
        
        size_t max_depth = std::min(size_t(100), size / 4);  // Limit depth to prevent infinite loops
        
        // Create deeply nested structure
        for (size_t i = 0; i < max_depth; ++i) {
            std::string nested_name = "level" + std::to_string(i);
            deep_printer.OpenElement(nested_name.c_str());
            deep_printer.PushAttribute("depth", static_cast<int>(i));
        }
        
        // Close all elements
        for (size_t i = 0; i < max_depth; ++i) {
            deep_printer.CloseElement();
        }
        
        // Test the result
        const char* deep_result = deep_printer.CStr();
    }
    
    // 4. Test mismatched OpenElement/CloseElement calls
    {
        tinyxml2::XMLPrinter mismatch_printer;
        
        // Test various element open/close patterns that might cause issues
        mismatch_printer.OpenElement("root");
        mismatch_printer.OpenElement("child1");
        mismatch_printer.OpenElement("child2");
        
        // Close in different orders or counts
        size_t close_count = size % 5;  // 0-4 close operations
        for (size_t i = 0; i < close_count; ++i) {
            mismatch_printer.CloseElement();
        }
        
        // Try to get the result even with mismatched elements
        const char* mismatch_result = mismatch_printer.CStr();
    }
    
    return 0;
}