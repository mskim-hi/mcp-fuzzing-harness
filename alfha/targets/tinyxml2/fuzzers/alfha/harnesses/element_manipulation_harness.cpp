#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Split input data for different uses
    size_t split1 = size / 4;
    size_t split2 = size / 2;
    size_t split3 = (3 * size) / 4;
    
    tinyxml2::XMLDocument doc;
    
    // Create element names and text content from fuzzer input
    std::string element_name;
    std::string text_content;
    std::string comment_content;
    std::string value_content;
    
    if (split1 > 0) {
        element_name = std::string(reinterpret_cast<const char*>(data), split1);
        // Remove null bytes and other problematic chars from element name
        for (char& c : element_name) {
            if (c == '\0' || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'') {
                c = '_';
            }
        }
        if (element_name.empty() || element_name[0] >= '0' && element_name[0] <= '9') {
            element_name = "fuzz_element";
        }
    } else {
        element_name = "test";
    }
    
    if (split2 > split1) {
        text_content = std::string(reinterpret_cast<const char*>(data + split1), split2 - split1);
    }
    
    if (split3 > split2) {
        comment_content = std::string(reinterpret_cast<const char*>(data + split2), split3 - split2);
    }
    
    if (size > split3) {
        value_content = std::string(reinterpret_cast<const char*>(data + split3), size - split3);
    }
    
    // Test element creation with fuzzer data
    tinyxml2::XMLElement* root = doc.NewElement(element_name.c_str());
    if (!root) return 0;
    
    doc.InsertEndChild(root);
    
    // Test value setting
    if (!value_content.empty()) {
        root->SetValue(value_content.c_str());
    }
    
    // Test text insertion
    if (!text_content.empty()) {
        tinyxml2::XMLText* textNode = doc.NewText(text_content.c_str());
        if (textNode) {
            root->InsertEndChild(textNode);
            
            // Test CDATA setting
            textNode->SetCData(true);
            textNode->SetCData(false);
        }
    }
    
    // Test comment insertion
    if (!comment_content.empty()) {
        tinyxml2::XMLComment* commentNode = doc.NewComment(comment_content.c_str());
        if (commentNode) {
            root->InsertEndChild(commentNode);
        }
    }
    
    // Test child element creation and manipulation
    for (size_t i = 0; i < std::min(size_t(5), size / 10); ++i) {
        std::string child_name = "child_" + std::to_string(i);
        tinyxml2::XMLElement* child = doc.NewElement(child_name.c_str());
        if (child) {
            root->InsertEndChild(child);
            
            // Test different insertion methods
            tinyxml2::XMLElement* grandchild = doc.NewElement("grandchild");
            if (grandchild) {
                child->InsertFirstChild(grandchild);
                
                tinyxml2::XMLElement* sibling = doc.NewElement("sibling");
                if (sibling) {
                    child->InsertAfterChild(grandchild, sibling);
                }
            }
        }
    }
    
    // Test navigation and deletion
    tinyxml2::XMLElement* first_child = root->FirstChildElement();
    if (first_child) {
        tinyxml2::XMLElement* next = first_child->NextSiblingElement();
        
        // Test deletion
        root->DeleteChild(first_child);
        
        if (next) {
            // Test deep cloning
            tinyxml2::XMLNode* cloned = next->DeepClone(&doc);
            if (cloned) {
                root->InsertEndChild(cloned);
            }
        }
    }
    
    // Test visitor pattern
    class TestVisitor : public tinyxml2::XMLVisitor {
    public:
        virtual bool VisitEnter(const tinyxml2::XMLElement& element, const tinyxml2::XMLAttribute* firstAttribute) override {
            return true;
        }
        virtual bool Visit(const tinyxml2::XMLText& text) override {
            return true;
        }
        virtual bool Visit(const tinyxml2::XMLComment& comment) override {
            return true;
        }
    };
    
    TestVisitor visitor;
    doc.Accept(&visitor);
    
    return 0;
}