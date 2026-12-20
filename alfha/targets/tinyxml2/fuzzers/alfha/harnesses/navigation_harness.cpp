#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <set>
#include <functional>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Create XML structure from fuzzer input
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLError parse_result = doc.Parse(xml_content.c_str());
    
    // If parsing fails, create a structure manually with fuzzer data
    if (parse_result != tinyxml2::XML_SUCCESS) {
        doc.Clear();
        
        // Create a complex tree structure for navigation testing
        tinyxml2::XMLElement* root = doc.NewElement("fuzz_root");
        if (root) {
            doc.InsertEndChild(root);
            
            // Create multiple child elements with fuzzer data
            size_t max_children = std::min(size_t(10), size / 20);
            for (size_t i = 0; i < max_children; ++i) {
                std::string child_name = "child_" + std::to_string(i);
                tinyxml2::XMLElement* child = doc.NewElement(child_name.c_str());
                if (child) {
                    root->InsertEndChild(child);
                    
                    // Add some attributes and text content
                    std::string attr_value;
                    if (i * 10 < size) {
                        size_t attr_len = std::min(size_t(20), size - i * 10);
                        attr_value = std::string(reinterpret_cast<const char*>(data + i * 10), attr_len);
                    }
                    
                    child->SetAttribute("id", static_cast<int>(i));
                    if (!attr_value.empty()) {
                        child->SetAttribute("data", attr_value.c_str());
                    }
                    
                    // Add grandchildren for deeper navigation
                    if (i % 3 == 0) {
                        tinyxml2::XMLElement* grandchild = doc.NewElement("grandchild");
                        if (grandchild) {
                            child->InsertEndChild(grandchild);
                            
                            tinyxml2::XMLText* text = doc.NewText(attr_value.c_str());
                            if (text) {
                                grandchild->InsertEndChild(text);
                            }
                        }
                    }
                }
            }
        }
    }
    
    // Test navigation functions for potential vulnerabilities
    
    // 1. Test RootElement access
    {
        tinyxml2::XMLElement* root = doc.RootElement();
        const tinyxml2::XMLElement* const_root = doc.RootElement();
        
        if (root) {
            // Test basic navigation from root
            tinyxml2::XMLElement* first_child = root->FirstChildElement();
            tinyxml2::XMLElement* last_child = root->LastChildElement();
            
            // Test navigation with null pointer dereferences
            if (first_child) {
                const char* first_name = first_child->Name();
                const char* first_value = first_child->Value();
            }
            
            if (last_child) {
                const char* last_name = last_child->Name();
                const char* last_value = last_child->Value();
            }
        }
    }
    
    // 2. Test sibling navigation with potential null pointer issues
    {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            tinyxml2::XMLElement* current = root->FirstChildElement();
            
            // Navigate through all siblings
            int navigation_count = 0;
            while (current && navigation_count < 1000) {  // Prevent infinite loops
                // Test current element access
                const char* name = current->Name();
                const char* text = current->GetText();
                
                // Test NextSiblingElement - potential null pointer dereference
                tinyxml2::XMLElement* next = current->NextSiblingElement();
                
                // Test PreviousSiblingElement  
                tinyxml2::XMLElement* prev = current->PreviousSiblingElement();
                
                // Test with name parameter
                tinyxml2::XMLElement* next_named = current->NextSiblingElement("child_1");
                tinyxml2::XMLElement* prev_named = current->PreviousSiblingElement("child_0");
                
                // Test navigation from children
                if (current->FirstChildElement()) {
                    tinyxml2::XMLElement* child = current->FirstChildElement();
                    tinyxml2::XMLElement* child_next = child->NextSiblingElement();
                    tinyxml2::XMLElement* child_prev = child->PreviousSiblingElement();
                }
                
                current = next;
                navigation_count++;
            }
        }
    }
    
    // 3. Test LastChild and LastChildElement
    {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            // Test LastChild (returns XMLNode*)
            tinyxml2::XMLNode* last_node = root->LastChild();
            const tinyxml2::XMLNode* const_last_node = root->LastChild();
            
            if (last_node) {
                // Test type conversion
                tinyxml2::XMLElement* last_as_element = last_node->ToElement();
                tinyxml2::XMLText* last_as_text = last_node->ToText();
                tinyxml2::XMLComment* last_as_comment = last_node->ToComment();
                
                // Test parent navigation
                tinyxml2::XMLNode* parent = last_node->Parent();
            }
            
            // Test LastChildElement with and without name
            tinyxml2::XMLElement* last_child = root->LastChildElement();
            tinyxml2::XMLElement* last_child_named = root->LastChildElement("child_9");
            
            if (last_child) {
                // Navigate backwards from last child
                tinyxml2::XMLElement* prev_from_last = last_child->PreviousSiblingElement();
                
                // Test reverse navigation
                tinyxml2::XMLElement* current = last_child;
                int reverse_count = 0;
                while (current && reverse_count < 1000) {
                    const char* name = current->Name();
                    current = current->PreviousSiblingElement();
                    reverse_count++;
                }
            }
        }
    }
    
    // 4. Test navigation with malformed XML structures
    {
        // Create XML with potentially problematic structure
        std::string malformed_xml = "<root>";
        malformed_xml += xml_content;
        malformed_xml += "</root>";
        
        tinyxml2::XMLDocument malformed_doc;
        malformed_doc.Parse(malformed_xml.c_str());
        
        if (malformed_doc.Error() == false) {
            tinyxml2::XMLElement* malformed_root = malformed_doc.RootElement();
            if (malformed_root) {
                // Test navigation on potentially malformed content
                tinyxml2::XMLElement* child = malformed_root->FirstChildElement();
                while (child) {
                    const char* child_text = child->GetText();
                    tinyxml2::XMLElement* grandchild = child->FirstChildElement();
                    
                    if (grandchild) {
                        tinyxml2::XMLElement* next_grand = grandchild->NextSiblingElement();
                    }
                    
                    child = child->NextSiblingElement();
                }
            }
        }
    }
    
    // 5. Test navigation with circular references (defensive)
    {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            // Test deep navigation that might reveal circular reference bugs
            std::set<const tinyxml2::XMLElement*> visited;
            
            std::function<void(const tinyxml2::XMLElement*, int)> safe_navigate = 
                [&](const tinyxml2::XMLElement* elem, int depth) {
                    if (!elem || depth > 50 || visited.count(elem)) return;
                    
                    visited.insert(elem);
                    
                    // Test all navigation functions
                    elem->Name();
                    elem->GetText();
                    
                    const tinyxml2::XMLElement* first = elem->FirstChildElement();
                    const tinyxml2::XMLElement* last = elem->LastChildElement();
                    
                    if (first) {
                        safe_navigate(first, depth + 1);
                        
                        const tinyxml2::XMLElement* next = first->NextSiblingElement();
                        if (next) {
                            safe_navigate(next, depth + 1);
                        }
                    }
                };
            
            safe_navigate(root, 0);
        }
    }
    
    // 6. Test error handling and boundary conditions
    {
        // Test navigation on empty document
        tinyxml2::XMLDocument empty_doc;
        tinyxml2::XMLElement* empty_root = empty_doc.RootElement();  // Should be null
        
        if (empty_root) {  // Should not happen, but test anyway
            empty_root->FirstChildElement();
            empty_root->LastChildElement();
            empty_root->NextSiblingElement();
        }
        
        // Test navigation on document with only text
        tinyxml2::XMLDocument text_only_doc;
        text_only_doc.Parse(xml_content.c_str());
        
        tinyxml2::XMLElement* text_root = text_only_doc.RootElement();
        if (text_root) {
            // These should handle text-only content gracefully
            text_root->FirstChildElement();  // Should skip text nodes
            text_root->LastChildElement();   // Should skip text nodes
        }
    }
    
    return 0;
}