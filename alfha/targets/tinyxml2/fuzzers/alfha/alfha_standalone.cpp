#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <functional>
#include <set>
#include <climits>
#include <cfloat>
#include <fstream>
#include <unistd.h>
#include "tinyxml2.h"

// Forward declarations of all individual harness functions
namespace harnesses {
    void test_parse_functionality(const uint8_t *data, size_t size);
    void test_loadfile_functionality(const uint8_t *data, size_t size);
    void test_attribute_functionality(const uint8_t *data, size_t size);
    void test_element_manipulation(const uint8_t *data, size_t size);
    void test_xml_injection(const uint8_t *data, size_t size);
    void test_xmlprinter(const uint8_t *data, size_t size);
    void test_savefile_functionality(const uint8_t *data, size_t size);
    void test_text_query(const uint8_t *data, size_t size);
    void test_navigation(const uint8_t *data, size_t size);
    void test_parse_internals(const uint8_t *data, size_t size);
    void test_error_handling(const uint8_t *data, size_t size);
    void test_convenience_functions(const uint8_t *data, size_t size);
    void test_factory_functions(const uint8_t *data, size_t size);
}

// Main libFuzzer entry point - unified harness dispatcher
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Use first byte as harness selector (0-12 for 13 harnesses)
    uint8_t harness_selector = data[0] % 13;
    
    // Skip the selector byte for the actual test data
    const uint8_t *test_data = (size > 1) ? data + 1 : data;
    size_t test_size = (size > 1) ? size - 1 : size;
    
    try {
        switch (harness_selector) {
            case 0:
                harnesses::test_parse_functionality(test_data, test_size);
                break;
            case 1:
                harnesses::test_loadfile_functionality(test_data, test_size);
                break;
            case 2:
                harnesses::test_attribute_functionality(test_data, test_size);
                break;
            case 3:
                harnesses::test_element_manipulation(test_data, test_size);
                break;
            case 4:
                harnesses::test_xml_injection(test_data, test_size);
                break;
            case 5:
                harnesses::test_xmlprinter(test_data, test_size);
                break;
            case 6:
                harnesses::test_savefile_functionality(test_data, test_size);
                break;
            case 7:
                harnesses::test_text_query(test_data, test_size);
                break;
            case 8:
                harnesses::test_navigation(test_data, test_size);
                break;
            case 9:
                harnesses::test_parse_internals(test_data, test_size);
                break;
            case 10:
                harnesses::test_error_handling(test_data, test_size);
                break;
            case 11:
                harnesses::test_convenience_functions(test_data, test_size);
                break;
            case 12:
                harnesses::test_factory_functions(test_data, test_size);
                break;
        }
    } catch (...) {
        // Catch any exceptions to prevent termination
        return 0;
    }
    
    return 0;
}

// Custom XMLDocument subclass for parse_internals testing
class FuzzXMLDocument : public tinyxml2::XMLDocument {
public:
    FuzzXMLDocument() : tinyxml2::XMLDocument() {}
    
    char* TestSkipWhiteSpace(char* input) {
        int lineNum = 1;
        return tinyxml2::XMLUtil::SkipWhiteSpace(input, &lineNum);
    }
    
    void TestStringOperations(const char* input) {
        int lineNum = 1;
        const char* result = tinyxml2::XMLUtil::SkipWhiteSpace(input, &lineNum);
        
        for (const char* p = input; *p; ++p) {
            bool is_whitespace = tinyxml2::XMLUtil::IsWhiteSpace(*p);
            bool is_name_start = tinyxml2::XMLUtil::IsNameStartChar(*p);
            bool is_name_char = tinyxml2::XMLUtil::IsNameChar(*p);
        }
    }
};

// Implementation of all harness functions
namespace harnesses {

// 1. Parse functionality testing
void test_parse_functionality(const uint8_t *data, size_t size) {
    if (size == 0 || size > 1024 * 1024) return;
    
    char* xml_data = new char[size + 1];
    memcpy(xml_data, data, size);
    xml_data[size] = '\0';
    
    tinyxml2::XMLDocument doc;
    doc.Parse(xml_data, size);
    
    if (!doc.Error()) {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            const char* name = root->Name();
            const char* text = root->GetText();
            
            if (name) {
                volatile size_t name_len = strlen(name);
            }
            if (text) {
                volatile size_t text_len = strlen(text);
            }
            
            tinyxml2::XMLElement* child = root->FirstChildElement();
            while (child) {
                const char* child_name = child->Name();
                child = child->NextSiblingElement();
            }
        }
    }
    
    delete[] xml_data;
}

// 2. LoadFile functionality testing
void test_loadfile_functionality(const uint8_t *data, size_t size) {
    if (size == 0 || size > 512 * 1024) return;
    
    char temp_filename[] = "/tmp/tinyxml2_fuzz_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd == -1) return;
    
    if (write(fd, data, size) == -1) {
        close(fd);
        unlink(temp_filename);
        return;
    }
    close(fd);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLError result = doc.LoadFile(temp_filename);
    
    if (result == tinyxml2::XML_SUCCESS) {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            const char* name = root->Name();
            if (name) {
                volatile size_t len = strlen(name);
            }
        }
    }
    
    unlink(temp_filename);
}

// 3. Attribute functionality testing
void test_attribute_functionality(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* element = doc.NewElement("test");
    if (!element) return;
    
    doc.InsertEndChild(element);
    
    std::string attr_value(reinterpret_cast<const char*>(data), size);
    
    element->SetAttribute("string_attr", attr_value.c_str());
    
    if (!attr_value.empty()) {
        try {
            long long int_val = std::strtoll(attr_value.c_str(), nullptr, 10);
            if (int_val >= INT_MIN && int_val <= INT_MAX) {
                element->SetAttribute("int_attr", static_cast<int>(int_val));
            }
            
            double double_val = std::strtod(attr_value.c_str(), nullptr);
            element->SetAttribute("double_attr", double_val);
        } catch (...) {
            // Ignore conversion errors
        }
    }
    
    const char* retrieved = element->Attribute("string_attr");
    if (retrieved) {
        volatile size_t len = strlen(retrieved);
    }
    
    int int_result;
    element->QueryIntAttribute("int_attr", &int_result);
    
    double double_result;
    element->QueryDoubleAttribute("double_attr", &double_result);
}

// 4. Element manipulation testing
void test_element_manipulation(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    size_t split1 = size / 4;
    size_t split2 = size / 2;
    size_t split3 = (3 * size) / 4;
    
    std::string element_name, attr_name, attr_value, text_content;
    
    if (split1 > 0) {
        element_name = std::string(reinterpret_cast<const char*>(data), split1);
        for (char& c : element_name) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' || c == '/') {
                c = '_';
            }
        }
        if (element_name.empty() || (element_name[0] >= '0' && element_name[0] <= '9')) {
            element_name = "test_element";
        }
    } else {
        element_name = "test";
    }
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement(element_name.c_str());
    if (!root) return;
    
    doc.InsertEndChild(root);
    
    if (split2 > split1) {
        text_content = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
        tinyxml2::XMLText* text_node = doc.NewText(text_content.c_str());
        if (text_node) {
            root->InsertEndChild(text_node);
        }
    }
    
    tinyxml2::XMLElement* child = doc.NewElement("child");
    if (child) {
        root->InsertEndChild(child);
    }
    
    // Test navigation
    tinyxml2::XMLElement* first = root->FirstChildElement();
    if (first) {
        const char* name = first->Name();
    }
}

// 5. XML injection testing
void test_xml_injection(const uint8_t *data, size_t size) {
    if (size == 0 || size > 512 * 1024) return;
    
    char* xml_data = new char[size + 1];
    memcpy(xml_data, data, size);
    xml_data[size] = '\0';
    
    tinyxml2::XMLDocument doc;
    doc.Parse(xml_data);
    
    if (!doc.Error()) {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            std::function<void(const tinyxml2::XMLElement*, int)> traverse = 
                [&](const tinyxml2::XMLElement* elem, int depth) -> void {
                    if (!elem || depth > 50) return;
                    
                    const char* name = elem->Name();
                    const char* text = elem->GetText();
                    
                    if (name) {
                        volatile size_t name_len = strlen(name);
                    }
                    if (text) {
                        volatile size_t text_len = strlen(text);
                    }
                    
                    const tinyxml2::XMLElement* child = elem->FirstChildElement();
                    while (child) {
                        traverse(child, depth + 1);
                        child = child->NextSiblingElement();
                    }
                };
            
            traverse(root, 0);
        }
    }
    
    delete[] xml_data;
}

// 6. XMLPrinter testing
void test_xmlprinter(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    size_t split1 = size / 4;
    size_t split2 = size / 2;
    size_t split3 = (3 * size) / 4;
    
    std::string element_name = "test_elem";
    std::string attr_name = "attr";
    std::string attr_value, text_content;
    
    if (split2 > split1) {
        attr_value = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
    }
    if (size > split3) {
        text_content = std::string(reinterpret_cast<const char*>(data + split3), size - split3);
    }
    
    tinyxml2::XMLPrinter printer;
    printer.OpenElement(element_name.c_str());
    printer.PushAttribute(attr_name.c_str(), attr_value.c_str());
    
    if (!text_content.empty()) {
        printer.OpenElement("nested");
        printer.PushAttribute("text_attr", text_content.c_str());
        printer.CloseElement();
    }
    
    printer.CloseElement();
    
    const char* result = printer.CStr();
    if (result) {
        size_t result_size = printer.CStrSize();
        if (result_size > 0) {
            volatile char first = result[0];
        }
    }
}

// 7. SaveFile functionality testing
void test_savefile_functionality(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement("test_root");
    if (!root) return;
    
    doc.InsertEndChild(root);
    
    tinyxml2::XMLText* text = doc.NewText(xml_content.c_str());
    if (text) {
        root->InsertEndChild(text);
    }
    
    char temp_filename[] = "/tmp/tinyxml2_save_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd != -1) {
        close(fd);
        
        tinyxml2::XMLError save_result = doc.SaveFile(temp_filename);
        
        if (save_result == tinyxml2::XML_SUCCESS) {
            tinyxml2::XMLDocument load_doc;
            load_doc.LoadFile(temp_filename);
        }
        
        unlink(temp_filename);
    }
}

// 8. Text query functionality testing
void test_text_query(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string text_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement("test_root");
    if (!root) return;
    doc.InsertEndChild(root);
    
    tinyxml2::XMLText* text_node = doc.NewText(text_content.c_str());
    if (!text_node) return;
    root->InsertEndChild(text_node);
    
    int int_value;
    root->QueryIntText(&int_value);
    
    unsigned uint_value;
    root->QueryUnsignedText(&uint_value);
    
    int64_t int64_value;
    root->QueryInt64Text(&int64_value);
    
    bool bool_value;
    root->QueryBoolText(&bool_value);
    
    double double_value;
    root->QueryDoubleText(&double_value);
    
    float float_value;
    root->QueryFloatText(&float_value);
}

// 9. Navigation functionality testing
void test_navigation(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    doc.Parse(xml_content.c_str());
    
    if (!doc.Error()) {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            std::set<const tinyxml2::XMLElement*> visited;
            
            std::function<void(const tinyxml2::XMLElement*, int)> safe_navigate = 
                [&](const tinyxml2::XMLElement* elem, int depth) -> void {
                    if (!elem || depth > 50 || visited.count(elem)) return;
                    
                    visited.insert(elem);
                    
                    const char* name = elem->Name();
                    if (name) {
                        volatile size_t len = strlen(name);
                    }
                    
                    const tinyxml2::XMLElement* first = elem->FirstChildElement();
                    if (first) {
                        safe_navigate(first, depth + 1);
                    }
                    
                    const tinyxml2::XMLElement* next = elem->NextSiblingElement();
                    if (next) {
                        safe_navigate(next, depth + 1);
                    }
                };
            
            safe_navigate(root, 0);
        }
    }
}

// 10. Parse internals testing
void test_parse_internals(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    char* input_str = new char[size + 1];
    memcpy(input_str, data, size);
    input_str[size] = '\0';
    
    FuzzXMLDocument doc;
    
    char* ws_test = new char[size + 10];
    memcpy(ws_test, data, size);
    ws_test[size] = '\0';
    
    char* result = doc.TestSkipWhiteSpace(ws_test);
    if (result && result >= ws_test && result <= ws_test + size) {
        volatile char test_char = *result;
    }
    
    delete[] ws_test;
    
    doc.TestStringOperations(input_str);
    
    std::vector<std::string> malformed_inputs;
    malformed_inputs.push_back("<root><![CDATA[" + std::string(input_str) + "]]></root>");
    malformed_inputs.push_back("<root><!--" + std::string(input_str) + "--></root>");
    malformed_inputs.push_back("<root>&" + std::string(input_str) + ";</root>");
    
    for (const auto& malformed : malformed_inputs) {
        tinyxml2::XMLDocument malformed_doc;
        malformed_doc.Parse(malformed.c_str());
        
        if (malformed_doc.Error()) {
            const char* error_str = malformed_doc.ErrorStr();
            if (error_str) {
                volatile size_t len = strlen(error_str);
            }
        }
    }
    
    delete[] input_str;
}

// 11. Error handling testing
void test_error_handling(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    doc.Parse(xml_content.c_str());
    
    if (doc.Error()) {
        const char* error_str = doc.ErrorStr();
        if (error_str) {
            size_t error_len = strlen(error_str);
            
            if (error_len > 0) {
                volatile char first_char = error_str[0];
                if (error_len > 1) {
                    volatile char last_char = error_str[error_len - 1];
                }
                
                for (size_t i = 0; i < error_len && i < 100; ++i) {
                    if (error_str[i] == '%' && i + 1 < error_len) {
                        volatile char format_char = error_str[i + 1];
                    }
                }
            }
        }
        
        const char* error_name = doc.ErrorName();
        if (error_name) {
            volatile size_t name_len = strlen(error_name);
        }
        
        int error_line = doc.ErrorLineNum();
        if (error_line < 0) {
            volatile int test_line = error_line + 1;
        }
    }
    
    doc.ClearError();
    bool has_error = doc.Error();
}

// 12. Convenience functions testing
void test_convenience_functions(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string text_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* root = doc.NewElement("test_root");
    if (!root) return;
    doc.InsertEndChild(root);
    
    tinyxml2::XMLElement* child = root->InsertNewChildElement("child");
    if (child) {
        child->SetText(text_content.c_str());
        
        const char* retrieved_text = child->GetText();
        if (retrieved_text) {
            volatile size_t len = strlen(retrieved_text);
        }
        
        child->SetAttribute("test_attr", text_content.c_str());
        const char* attr_val = child->Attribute("test_attr");
        if (attr_val) {
            volatile size_t attr_len = strlen(attr_val);
        }
    }
    
    std::vector<std::string> extreme_values = {
        "",
        "0",
        "1",
        "-1",
        "2147483647",   // INT_MAX
        "-2147483648",  // INT_MIN
        "9223372036854775807",   // LLONG_MAX
        "-9223372036854775808",  // LLONG_MIN
        "3.40282e+38",  // FLT_MAX approx
        "1.79769e+308", // DBL_MAX approx
        "true",
        "false",
        "NaN",
        "inf",
        "-inf",
        text_content
    };
    
    for (const auto& extreme_val : extreme_values) {
        tinyxml2::XMLElement* test_elem = doc.NewElement("test");
        if (test_elem) {
            test_elem->SetText(extreme_val.c_str());
            
            int int_result;
            test_elem->QueryIntText(&int_result);
            
            double double_result;
            test_elem->QueryDoubleText(&double_result);
            
            bool bool_result;
            test_elem->QueryBoolText(&bool_result);
        }
    }
}

// 13. Factory functions testing
void test_factory_functions(const uint8_t *data, size_t size) {
    if (size == 0) return;
    
    std::string fuzzer_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    
    size_t split1 = size / 5;
    size_t split2 = (2 * size) / 5;
    size_t split3 = (3 * size) / 5;
    size_t split4 = (4 * size) / 5;
    
    std::string element_content, comment_content, text_content, declaration_content, unknown_content;
    
    if (split1 > 0) {
        element_content = std::string(reinterpret_cast<const char*>(data), split1);
        for (char& c : element_content) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' || c == '/' || c < 32) {
                c = '_';
            }
        }
        if (element_content.empty() || (element_content[0] >= '0' && element_content[0] <= '9')) {
            element_content = "fuzz_element";
        }
    } else {
        element_content = "test";
    }
    
    if (split2 > split1) {
        comment_content = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
    }
    if (split3 > split2) {
        text_content = std::string(reinterpret_cast<const char*>(data + split2), split3 - split2);
    }
    if (split4 > split3) {
        declaration_content = std::string(reinterpret_cast<const char*>(data + split3), split4 - split3);
    }
    if (size > split4) {
        unknown_content = std::string(reinterpret_cast<const char*>(data + split4), size - split4);
    }
    
    // Test NewElement
    tinyxml2::XMLElement* element = doc.NewElement(element_content.c_str());
    if (element) {
        doc.InsertEndChild(element);
        const char* name = element->Name();
        if (name) {
            volatile size_t name_len = strlen(name);
        }
    }
    
    // Test NewComment
    tinyxml2::XMLComment* comment = doc.NewComment(comment_content.c_str());
    if (comment) {
        doc.InsertEndChild(comment);
        const char* comment_value = comment->Value();
        if (comment_value) {
            volatile size_t comment_len = strlen(comment_value);
        }
    }
    
    // Test NewText
    tinyxml2::XMLText* text = doc.NewText(text_content.c_str());
    if (text) {
        const char* text_value = text->Value();
        if (text_value) {
            volatile size_t text_len = strlen(text_value);
        }
        
        text->SetCData(true);
        bool is_cdata = text->CData();
        
        text->SetCData(false);
        bool is_not_cdata = text->CData();
    }
    
    // Test NewDeclaration
    tinyxml2::XMLDeclaration* decl = doc.NewDeclaration(nullptr);
    if (decl) {
        const char* decl_value = decl->Value();
        if (decl_value) {
            volatile size_t decl_len = strlen(decl_value);
        }
    }
    
    // Test NewUnknown
    tinyxml2::XMLUnknown* unknown = doc.NewUnknown(unknown_content.c_str());
    if (unknown) {
        const char* unknown_value = unknown->Value();
        if (unknown_value) {
            volatile size_t unknown_len = strlen(unknown_value);
        }
    }
}

} // namespace harnesses