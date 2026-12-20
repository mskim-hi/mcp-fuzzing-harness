#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <climits>
#include <cfloat>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Create text content from fuzzer input
    std::string text_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement("test_root");
    if (!root) return 0;
    doc.InsertEndChild(root);
    
    // Create text node with fuzzer input
    tinyxml2::XMLText* text_node = doc.NewText(text_content.c_str());
    if (!text_node) return 0;
    root->InsertEndChild(text_node);
    
    // Test all Query*Text functions with potentially malicious text content
    
    // 1. Test QueryIntText - potential integer overflow/underflow
    {
        int int_value;
        tinyxml2::XMLError result = root->QueryIntText(&int_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test if parsed value is reasonable
            // Test edge cases around INT_MIN and INT_MAX
            if (int_value == INT_MIN || int_value == INT_MAX) {
                // These are potential overflow indicators
                volatile int test_val = int_value + 1;  // Might overflow
                volatile int test_val2 = int_value - 1; // Might underflow
            }
        }
    }
    
    // 2. Test QueryUnsignedText - potential unsigned overflow
    {
        unsigned uint_value;
        tinyxml2::XMLError result = root->QueryUnsignedText(&uint_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test edge cases
            if (uint_value == 0 || uint_value == UINT_MAX) {
                volatile unsigned test_val = uint_value + 1;  // Might wrap around
                volatile unsigned test_val2 = uint_value - 1; // Might wrap around
            }
        }
    }
    
    // 3. Test QueryInt64Text - 64-bit integer vulnerabilities
    {
        int64_t int64_value;
        tinyxml2::XMLError result = root->QueryInt64Text(&int64_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test 64-bit edge cases
            if (int64_value == INT64_MIN || int64_value == INT64_MAX) {
                volatile int64_t test_val = int64_value + 1;
                volatile int64_t test_val2 = int64_value - 1;
            }
        }
    }
    
    // 4. Test QueryUnsigned64Text
    {
        uint64_t uint64_value;
        tinyxml2::XMLError result = root->QueryUnsigned64Text(&uint64_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            if (uint64_value == 0 || uint64_value == UINT64_MAX) {
                volatile uint64_t test_val = uint64_value + 1;
                volatile uint64_t test_val2 = uint64_value - 1;
            }
        }
    }
    
    // 5. Test QueryBoolText - boolean parsing edge cases
    {
        bool bool_value;
        tinyxml2::XMLError result = root->QueryBoolText(&bool_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test boolean conversion with potentially tricky inputs
            volatile bool negated = !bool_value;
        }
    }
    
    // 6. Test QueryDoubleText - floating point vulnerabilities
    {
        double double_value;
        tinyxml2::XMLError result = root->QueryDoubleText(&double_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test for special floating point values
            if (double_value == 0.0 || double_value == DBL_MAX || double_value == -DBL_MAX) {
                volatile double test_val = double_value * 2.0;  // Might overflow to infinity
            }
            
            // Test for NaN and infinity
            if (double_value != double_value) {  // NaN check
                volatile double nan_test = double_value + 1.0;
            }
            
            // Test for infinity
            if (double_value == double_value && (double_value < -DBL_MAX || double_value > DBL_MAX)) {
                volatile double inf_test = double_value / 2.0;
            }
            
            // Test for subnormal numbers
            if (double_value != 0.0 && double_value > -DBL_MIN && double_value < DBL_MIN) {
                volatile double subnormal_test = double_value * 2.0;
            }
        }
    }
    
    // 7. Test QueryFloatText - single precision vulnerabilities
    {
        float float_value;
        tinyxml2::XMLError result = root->QueryFloatText(&float_value);
        
        if (result == tinyxml2::XML_SUCCESS) {
            // Test float edge cases
            if (float_value == 0.0f || float_value == FLT_MAX || float_value == -FLT_MAX) {
                volatile float test_val = float_value * 2.0f;
            }
            
            // Test for NaN and infinity in float
            if (float_value != float_value) {  // NaN
                volatile float nan_test = float_value + 1.0f;
            }
        }
    }
    
    // 8. Test with multiple text nodes in the same element
    {
        // Add another text node to create mixed content
        std::string additional_text = "additional_";
        additional_text.append(reinterpret_cast<const char*>(data), std::min(size, size_t(32)));
        
        tinyxml2::XMLText* additional_text_node = doc.NewText(additional_text.c_str());
        if (additional_text_node) {
            root->InsertEndChild(additional_text_node);
            
            // Test queries with multiple text nodes (should use first text node)
            int multi_int;
            root->QueryIntText(&multi_int);
            
            double multi_double;
            root->QueryDoubleText(&multi_double);
        }
    }
    
    // 9. Test with CDATA content
    {
        tinyxml2::XMLElement* cdata_element = doc.NewElement("cdata_test");
        if (cdata_element) {
            root->InsertEndChild(cdata_element);
            
            tinyxml2::XMLText* cdata_text = doc.NewText(text_content.c_str());
            if (cdata_text) {
                cdata_text->SetCData(true);
                cdata_element->InsertEndChild(cdata_text);
                
                // Test queries on CDATA content
                int cdata_int;
                cdata_element->QueryIntText(&cdata_int);
                
                bool cdata_bool;
                cdata_element->QueryBoolText(&cdata_bool);
            }
        }
    }
    
    // 10. Test with empty and whitespace-only content
    {
        tinyxml2::XMLElement* empty_element = doc.NewElement("empty_test");
        if (empty_element) {
            root->InsertEndChild(empty_element);
            
            // Add whitespace-only text
            tinyxml2::XMLText* ws_text = doc.NewText("   \t\n\r   ");
            if (ws_text) {
                empty_element->InsertEndChild(ws_text);
                
                // Test queries on whitespace content
                int ws_int;
                empty_element->QueryIntText(&ws_int);
                
                double ws_double;
                empty_element->QueryDoubleText(&ws_double);
            }
        }
    }
    
    // 11. Test error handling and memory safety
    {
        // Test with null pointers (should be handled gracefully)
        tinyxml2::XMLError null_result;
        
        // These should not crash even with malformed input
        null_result = root->QueryIntText(nullptr);
        null_result = root->QueryDoubleText(nullptr);
        null_result = root->QueryBoolText(nullptr);
    }
    
    return 0;
}