#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "tinyxml2.h"

// Custom XMLDocument subclass to access protected parsing functions
class FuzzXMLDocument : public tinyxml2::XMLDocument {
public:
    FuzzXMLDocument() : tinyxml2::XMLDocument() {}
    
    // Expose internal parsing functions for direct testing
    char* TestSkipWhiteSpace(char* input) {
        int lineNum = 1;
        return tinyxml2::XMLUtil::SkipWhiteSpace(input, &lineNum);
    }
    
    // Test internal string operations that might be vulnerable
    void TestStringOperations(const char* input) {
        // Test whitespace handling edge cases
        int lineNum = 1;
        const char* result = tinyxml2::XMLUtil::SkipWhiteSpace(input, &lineNum);
        
        // Test character classification functions
        for (const char* p = input; *p; ++p) {
            bool is_whitespace = tinyxml2::XMLUtil::IsWhiteSpace(*p);
            bool is_name_start = tinyxml2::XMLUtil::IsNameStartChar(*p);
            bool is_name_char = tinyxml2::XMLUtil::IsNameChar(*p);
        }
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Null-terminate the input for string functions
    char* input_str = new char[size + 1];
    memcpy(input_str, data, size);
    input_str[size] = '\0';
    
    FuzzXMLDocument doc;
    
    // 1. Test SkipWhiteSpace function directly
    {
        char* ws_test = new char[size + 10];
        memcpy(ws_test, data, size);
        ws_test[size] = '\0';
        
        // Test SkipWhiteSpace with potentially malicious input
        char* result = doc.TestSkipWhiteSpace(ws_test);
        
        // Test if result pointer is valid and within bounds
        if (result && result >= ws_test && result <= ws_test + size) {
            // Test accessing the result
            volatile char test_char = *result;
        }
        
        delete[] ws_test;
    }
    
    // 2. Test string operation functions
    {
        doc.TestStringOperations(input_str);
    }
    
    // 3. Test Parse function with various malformed inputs
    {
        // Test parsing with potential buffer overflow scenarios
        
        // Very long element names
        std::string long_element = "<";
        long_element.append(std::min(size, size_t(10000)), 'a');
        long_element += ">";
        
        tinyxml2::XMLDocument overflow_doc;
        overflow_doc.Parse(long_element.c_str());
        
        // Very long attribute values
        std::string long_attr = "<root attr=\"";
        long_attr += std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(10000)));
        long_attr += "\" />";
        
        tinyxml2::XMLDocument attr_doc;
        attr_doc.Parse(long_attr.c_str());
        
        // Very deeply nested elements
        std::string nested;
        size_t max_depth = std::min(size_t(100), size / 10);
        for (size_t i = 0; i < max_depth; ++i) {
            nested += "<level" + std::to_string(i) + ">";
        }
        nested += "content";
        for (size_t i = 0; i < max_depth; ++i) {
            nested += "</level" + std::to_string(max_depth - 1 - i) + ">";
        }
        
        tinyxml2::XMLDocument nested_doc;
        nested_doc.Parse(nested.c_str());
    }
    
    // 4. Test malformed XML constructs that might cause parsing issues
    {
        std::vector<std::string> malformed_inputs;
        
        // Malformed CDATA
        malformed_inputs.push_back("<root><![CDATA[" + std::string(input_str) + "]]></root>");
        
        // Malformed comments
        malformed_inputs.push_back("<root><!--" + std::string(input_str) + "--></root>");
        
        // Malformed processing instructions
        malformed_inputs.push_back("<root><?xml" + std::string(input_str) + "?></root>");
        
        // Malformed entity references
        malformed_inputs.push_back("<root>&" + std::string(input_str) + ";</root>");
        
        // Malformed DOCTYPE
        malformed_inputs.push_back("<!DOCTYPE " + std::string(input_str) + "><root/>");
        
        // Mixed malformed constructs
        std::string mixed = "<root attr=\"";
        mixed += std::string(input_str);
        mixed += "\">";
        mixed += "<!--" + std::string(input_str) + "-->";
        mixed += "<![CDATA[" + std::string(input_str) + "]]>";
        mixed += "</root>";
        malformed_inputs.push_back(mixed);
        
        // Test each malformed input
        for (const auto& malformed : malformed_inputs) {
            tinyxml2::XMLDocument malformed_doc;
            malformed_doc.Parse(malformed.c_str());
            
            // Test error handling
            if (malformed_doc.Error()) {
                const char* error_str = malformed_doc.ErrorStr();
                const char* error_name = malformed_doc.ErrorName();
                int error_line = malformed_doc.ErrorLineNum();
                tinyxml2::XMLError error_id = malformed_doc.ErrorID();
                
                // Test error string access
                if (error_str) {
                    volatile size_t len = strlen(error_str);
                }
                
                if (error_name) {
                    volatile size_t name_len = strlen(error_name);
                }
            }
        }
    }
    
    // 5. Test entity processing vulnerabilities
    {
        // Test various entity constructs
        std::vector<std::string> entity_tests;
        
        // Standard entities
        entity_tests.push_back("<root>&amp;&lt;&gt;&quot;&apos;</root>");
        
        // Numeric entities
        entity_tests.push_back("<root>&#65;&#x41;&#255;&#xFF;</root>");
        
        // Potentially malicious entities with fuzzer data
        std::string entity_content = "<root>&amp;" + std::string(input_str) + "&lt;</root>";
        entity_tests.push_back(entity_content);
        
        // Very long entity names
        std::string long_entity = "<root>&";
        long_entity += std::string(reinterpret_cast<const char*>(data), std::min(size, size_t(1000)));
        long_entity += ";</root>";
        entity_tests.push_back(long_entity);
        
        for (const auto& entity_test : entity_tests) {
            tinyxml2::XMLDocument entity_doc;
            entity_doc.Parse(entity_test.c_str());
            
            if (!entity_doc.Error()) {
                tinyxml2::XMLElement* root = entity_doc.RootElement();
                if (root) {
                    const char* text = root->GetText();
                    if (text) {
                        volatile size_t text_len = strlen(text);
                    }
                }
            }
        }
    }
    
    // 6. Test text parsing with various character encodings and edge cases
    {
        // Test with null bytes in the middle
        std::string null_test(input_str);
        if (null_test.size() > 4) {
            null_test[null_test.size() / 2] = '\0';
        }
        
        tinyxml2::XMLDocument null_doc;
        null_doc.Parse(null_test.c_str(), null_test.size());
        
        // Test with high-bit characters
        std::string high_bit_test = "<root>";
        for (size_t i = 0; i < std::min(size, size_t(100)); ++i) {
            high_bit_test += static_cast<char>(data[i] | 0x80);
        }
        high_bit_test += "</root>";
        
        tinyxml2::XMLDocument high_bit_doc;
        high_bit_doc.Parse(high_bit_test.c_str());
        
        // Test with control characters
        std::string control_test = "<root>";
        for (size_t i = 0; i < std::min(size, size_t(32)); ++i) {
            if (data[i] < 32 && data[i] != '\t' && data[i] != '\n' && data[i] != '\r') {
                control_test += static_cast<char>(data[i]);
            }
        }
        control_test += "</root>";
        
        tinyxml2::XMLDocument control_doc;
        control_doc.Parse(control_test.c_str());
    }
    
    // 7. Test Parse with size parameter
    {
        // Test parsing with explicit size that might not match string length
        size_t test_sizes[] = {0, 1, size/2, size, size*2};
        
        for (size_t test_size : test_sizes) {
            tinyxml2::XMLDocument size_doc;
            size_doc.Parse(input_str, test_size);
            
            // Check if parsing handled size correctly
            if (!size_doc.Error()) {
                tinyxml2::XMLElement* root = size_doc.RootElement();
                if (root) {
                    const char* name = root->Name();
                    if (name) {
                        volatile size_t name_len = strlen(name);
                    }
                }
            }
        }
    }
    
    delete[] input_str;
    return 0;
}