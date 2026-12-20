#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <climits>
#include <cfloat>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Create XML content from fuzzer input
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement("test_root");
    if (!root) return 0;
    doc.InsertEndChild(root);
    
    // Split fuzzer input for different uses
    size_t split1 = size / 4;
    size_t split2 = size / 2;
    size_t split3 = (3 * size) / 4;
    
    std::string attr_name = "fuzz_attr";
    std::string attr_value;
    std::string text_content;
    std::string element_name = "fuzz_element";
    
    if (split1 > 0) {
        attr_value = std::string(reinterpret_cast<const char*>(data), split1);
    }
    if (split2 > split1) {
        text_content = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
    }
    if (split3 > split2) {
        std::string name_data(reinterpret_cast<const char*>(data + split2), split3 - split2);
        // Sanitize element name
        for (char& c : name_data) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' || c < 32) {
                c = '_';
            }
        }
        if (!name_data.empty() && !(name_data[0] >= '0' && name_data[0] <= '9')) {
            element_name = name_data;
        }
    }
    
    // Test convenience attribute functions - potential type confusion vulnerabilities
    
    // 1. Test *Attribute convenience functions (non-Query versions)
    {
        // Set attribute with fuzzer data
        root->SetAttribute(attr_name.c_str(), attr_value.c_str());
        
        // Test IntAttribute - potential integer overflow
        int int_attr = root->IntAttribute(attr_name.c_str(), 42);
        
        // Test with extreme default values
        int extreme_default = root->IntAttribute(attr_name.c_str(), INT_MAX);
        int negative_default = root->IntAttribute(attr_name.c_str(), INT_MIN);
        
        // Test UnsignedAttribute - potential wraparound
        unsigned uint_attr = root->UnsignedAttribute(attr_name.c_str(), 42U);
        unsigned max_uint_default = root->UnsignedAttribute(attr_name.c_str(), UINT_MAX);
        
        // Test Int64Attribute - 64-bit overflow
        int64_t int64_attr = root->Int64Attribute(attr_name.c_str(), 42LL);
        int64_t max_int64_default = root->Int64Attribute(attr_name.c_str(), INT64_MAX);
        int64_t min_int64_default = root->Int64Attribute(attr_name.c_str(), INT64_MIN);
        
        // Test Unsigned64Attribute
        uint64_t uint64_attr = root->Unsigned64Attribute(attr_name.c_str(), 42ULL);
        uint64_t max_uint64_default = root->Unsigned64Attribute(attr_name.c_str(), UINT64_MAX);
        
        // Test BoolAttribute - potential logical confusion
        bool bool_attr = root->BoolAttribute(attr_name.c_str(), false);
        bool bool_true_default = root->BoolAttribute(attr_name.c_str(), true);
        
        // Test DoubleAttribute - floating point vulnerabilities
        double double_attr = root->DoubleAttribute(attr_name.c_str(), 3.14);
        double max_double_default = root->DoubleAttribute(attr_name.c_str(), DBL_MAX);
        double min_double_default = root->DoubleAttribute(attr_name.c_str(), -DBL_MAX);
        double inf_default = root->DoubleAttribute(attr_name.c_str(), 1.0 / 0.0);  // Infinity
        double nan_default = root->DoubleAttribute(attr_name.c_str(), 0.0 / 0.0);  // NaN
        
        // Test FloatAttribute
        float float_attr = root->FloatAttribute(attr_name.c_str(), 2.718f);
        float max_float_default = root->FloatAttribute(attr_name.c_str(), FLT_MAX);
        float min_float_default = root->FloatAttribute(attr_name.c_str(), -FLT_MAX);
        
        // Test with non-existent attributes (should return defaults)
        int missing_int = root->IntAttribute("nonexistent_attr", 999);
        double missing_double = root->DoubleAttribute("nonexistent_attr", 999.999);
        
        // Test edge cases with the parsed values
        if (int_attr == INT_MAX || int_attr == INT_MIN) {
            volatile int overflow_test = int_attr + 1;  // Potential overflow
        }
        
        if (uint_attr == UINT_MAX) {
            volatile unsigned underflow_test = uint_attr + 1;  // Wraparound
        }
        
        // Test floating point special values
        if (double_attr != double_attr) {  // NaN check
            volatile double nan_test = double_attr + 1.0;
        }
        
        if (double_attr == DBL_MAX || double_attr == -DBL_MAX) {
            volatile double inf_test = double_attr * 2.0;  // Potential infinity
        }
    }
    
    // 2. Test *Text convenience functions
    {
        // Create element with text content
        tinyxml2::XMLElement* text_element = doc.NewElement(element_name.c_str());
        if (text_element) {
            root->InsertEndChild(text_element);
            
            tinyxml2::XMLText* text_node = doc.NewText(text_content.c_str());
            if (text_node) {
                text_element->InsertEndChild(text_node);
            }
            
            // Test IntText - potential integer parsing vulnerabilities
            int int_text = text_element->IntText(123);
            int extreme_int_default = text_element->IntText(INT_MAX);
            
            // Test UnsignedText
            unsigned uint_text = text_element->UnsignedText(456U);
            unsigned max_uint_text_default = text_element->UnsignedText(UINT_MAX);
            
            // Test Int64Text
            int64_t int64_text = text_element->Int64Text(789LL);
            int64_t max_int64_text_default = text_element->Int64Text(INT64_MAX);
            
            // Test Unsigned64Text
            uint64_t uint64_text = text_element->Unsigned64Text(101112ULL);
            
            // Test BoolText
            bool bool_text = text_element->BoolText(false);
            bool bool_text_true = text_element->BoolText(true);
            
            // Test DoubleText
            double double_text = text_element->DoubleText(3.14159);
            double extreme_double_text = text_element->DoubleText(DBL_MAX);
            
            // Test FloatText
            float float_text = text_element->FloatText(2.718f);
            float extreme_float_text = text_element->FloatText(FLT_MAX);
            
            // Test edge case behaviors
            if (int_text == INT_MAX || int_text == INT_MIN) {
                volatile int text_overflow = int_text;
            }
            
            if (double_text != double_text) {  // NaN
                volatile double text_nan = double_text;
            }
        }
    }
    
    // 3. Test FindAttribute function
    {
        // Add multiple attributes with fuzzer data
        for (size_t i = 0; i < std::min(size_t(10), size / 20); ++i) {
            std::string multi_attr = "attr_" + std::to_string(i);
            std::string multi_value;
            if (i * 5 < size) {
                size_t value_len = std::min(size_t(10), size - i * 5);
                multi_value = std::string(reinterpret_cast<const char*>(data + i * 5), value_len);
            }
            root->SetAttribute(multi_attr.c_str(), multi_value.c_str());
        }
        
        // Test FindAttribute with existing and non-existing names
        const tinyxml2::XMLAttribute* found_attr = root->FindAttribute(attr_name.c_str());
        const tinyxml2::XMLAttribute* missing_attr = root->FindAttribute("nonexistent");
        
        if (found_attr) {
            // Test attribute access
            const char* found_name = found_attr->Name();
            const char* found_value = found_attr->Value();
            
            if (found_name && found_value) {
                volatile size_t name_len = strlen(found_name);
                volatile size_t value_len = strlen(found_value);
            }
        }
        
        // Test FindAttribute with potentially malicious names
        root->FindAttribute("");  // Empty name
        root->FindAttribute(nullptr);  // Null name (should be handled gracefully)
        
        if (!attr_value.empty()) {
            root->FindAttribute(attr_value.c_str());  // Use fuzzer data as attribute name
        }
    }
    
    // 4. Test InsertNew* convenience functions
    {
        // Test InsertNewChildElement - potential name injection
        tinyxml2::XMLElement* new_child = root->InsertNewChildElement(element_name.c_str());
        if (new_child) {
            new_child->SetAttribute("created_by", "InsertNewChildElement");
        }
        
        // Test InsertNewComment - potential comment injection
        std::string comment_text = "Comment: " + text_content;
        tinyxml2::XMLComment* new_comment = root->InsertNewComment(comment_text.c_str());
        
        // Test InsertNewText - potential text injection
        std::string insert_text = "Text: " + attr_value;
        tinyxml2::XMLText* new_text = root->InsertNewText(insert_text.c_str());
        
        // Test InsertNewDeclaration - potential XML declaration injection
        std::string decl_text = "version=\"1.0\" encoding=\"" + text_content + "\"";
        tinyxml2::XMLDeclaration* new_decl = root->InsertNewDeclaration(decl_text.c_str());
        
        // Test InsertNewUnknown - potential unknown node injection
        std::string unknown_text = "unknown " + attr_value;
        tinyxml2::XMLUnknown* new_unknown = root->InsertNewUnknown(unknown_text.c_str());
    }
    
    // 5. Test NewDeclaration and NewUnknown at document level
    {
        // Test NewDeclaration with potentially malicious content
        std::string dangerous_decl = "version=\"1.0\" standalone=\"" + xml_content + "\"";
        tinyxml2::XMLDeclaration* doc_decl = doc.NewDeclaration(dangerous_decl.c_str());
        if (doc_decl) {
            // Test if declaration was created successfully
            const char* decl_value = doc_decl->Value();
            if (decl_value) {
                volatile size_t decl_len = strlen(decl_value);
            }
        }
        
        // Test NewUnknown with fuzzer data
        tinyxml2::XMLUnknown* doc_unknown = doc.NewUnknown(xml_content.c_str());
        if (doc_unknown) {
            const char* unknown_value = doc_unknown->Value();
            if (unknown_value) {
                volatile size_t unknown_len = strlen(unknown_value);
            }
        }
    }
    
    // 6. Test extreme attribute/text parsing scenarios
    {
        // Create attributes with extreme numeric values as strings
        std::vector<std::string> extreme_values = {
            "2147483647",    // INT_MAX
            "-2147483648",   // INT_MIN
            "4294967295",    // UINT_MAX
            "9223372036854775807",   // INT64_MAX
            "-9223372036854775808",  // INT64_MIN
            "18446744073709551615",  // UINT64_MAX
            "1.7976931348623157e+308",  // DBL_MAX
            "2.2250738585072014e-308",  // DBL_MIN
            "inf", "infinity", "-inf",   // Infinity variations
            "nan", "NaN", "-nan",        // NaN variations
            "1e308", "1e-308", "1e400",  // Scientific notation edge cases
            xml_content.substr(0, std::min(size_t(20), size))  // Fuzzer data
        };
        
        for (const auto& extreme_val : extreme_values) {
            tinyxml2::XMLElement* extreme_elem = doc.NewElement("extreme");
            if (extreme_elem) {
                root->InsertEndChild(extreme_elem);
                
                // Set as attribute
                extreme_elem->SetAttribute("extreme_attr", extreme_val.c_str());
                
                // Test all convenience functions with extreme value
                volatile int conv_int = extreme_elem->IntAttribute("extreme_attr", 0);
                volatile unsigned conv_uint = extreme_elem->UnsignedAttribute("extreme_attr", 0);
                volatile double conv_double = extreme_elem->DoubleAttribute("extreme_attr", 0.0);
                volatile bool conv_bool = extreme_elem->BoolAttribute("extreme_attr", false);
                
                // Set as text and test
                tinyxml2::XMLText* extreme_text = doc.NewText(extreme_val.c_str());
                if (extreme_text) {
                    extreme_elem->InsertEndChild(extreme_text);
                    
                    volatile int text_int = extreme_elem->IntText(0);
                    volatile double text_double = extreme_elem->DoubleText(0.0);
                    volatile bool text_bool = extreme_elem->BoolText(false);
                }
            }
        }
    }
    
    return 0;
}