#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    // Create test content from fuzzer input
    std::string fuzzer_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    
    // Split fuzzer data for different content types
    size_t split1 = size / 5;
    size_t split2 = (2 * size) / 5;
    size_t split3 = (3 * size) / 5;
    size_t split4 = (4 * size) / 5;
    
    std::string element_content;
    std::string comment_content;
    std::string text_content;
    std::string declaration_content;
    std::string unknown_content;
    
    if (split1 > 0) {
        element_content = std::string(reinterpret_cast<const char*>(data), split1);
        // Sanitize element name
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
    
    // 1. Test NewElement with various potentially dangerous names
    {
        // Test basic NewElement
        tinyxml2::XMLElement* element = doc.NewElement(element_content.c_str());
        if (element) {
            doc.InsertEndChild(element);
            
            // Test element name access
            const char* name = element->Name();
            if (name) {
                volatile size_t name_len = strlen(name);
            }
        }
        
        // Test NewElement with edge case names
        std::vector<std::string> edge_case_names = {
            "",                    // Empty name
            " ",                   // Space
            "\t\n\r",             // Whitespace
            "123",                 // Numeric start
            "element with spaces", // Invalid XML name
            "element<with>brackets",
            "element\"with'quotes",
            "element&with&entities",
            std::string(1000, 'a'), // Very long name
            fuzzer_content.substr(0, std::min(size_t(50), size))
        };
        
        for (const auto& edge_name : edge_case_names) {
            tinyxml2::XMLElement* edge_element = doc.NewElement(edge_name.c_str());
            if (edge_element) {
                // Element creation succeeded with potentially invalid name
                const char* created_name = edge_element->Name();
                if (created_name) {
                    volatile size_t created_len = strlen(created_name);
                }
                // Don't insert into document to avoid structure corruption
            }
        }
        
        // Test NewElement with null pointer
        tinyxml2::XMLElement* null_element = doc.NewElement(nullptr);
        if (null_element) {
            // Should this succeed? Test the behavior
            const char* null_name = null_element->Name();
        }
    }
    
    // 2. Test NewComment with potentially dangerous content
    {
        // Test basic NewComment
        tinyxml2::XMLComment* comment = doc.NewComment(comment_content.c_str());
        if (comment) {
            doc.InsertEndChild(comment);
            
            const char* comment_value = comment->Value();
            if (comment_value) {
                volatile size_t comment_len = strlen(comment_value);
            }
        }
        
        // Test comments with XML-breaking content
        std::vector<std::string> dangerous_comments = {
            "--><!--",                    // Comment break
            "-- double dash --",          // Invalid XML comment
            "<![CDATA[attack]]>",        // CDATA injection
            "<?xml version=\"1.0\"?>",   // XML declaration injection
            "<script>alert('xss')</script>", // Script injection
            std::string(10000, '-'),     // Very long comment
            comment_content + "-->" + comment_content,  // Fuzzer data with comment break
        };
        
        for (const auto& dangerous_comment : dangerous_comments) {
            tinyxml2::XMLComment* danger_comment = doc.NewComment(dangerous_comment.c_str());
            if (danger_comment) {
                const char* danger_value = danger_comment->Value();
                if (danger_value) {
                    // Check if dangerous content was properly escaped/handled
                    volatile bool has_double_dash = (strstr(danger_value, "--") != nullptr);
                    volatile bool has_comment_end = (strstr(danger_value, "-->") != nullptr);
                }
            }
        }
        
        // Test NewComment with null
        tinyxml2::XMLComment* null_comment = doc.NewComment(nullptr);
        if (null_comment) {
            const char* null_comment_value = null_comment->Value();
        }
    }
    
    // 3. Test NewText with various content including CDATA
    {
        // Test basic NewText
        tinyxml2::XMLText* text = doc.NewText(text_content.c_str());
        if (text) {
            // Don't insert yet, test properties first
            const char* text_value = text->Value();
            if (text_value) {
                volatile size_t text_len = strlen(text_value);
            }
            
            // Test CDATA functionality
            text->SetCData(true);
            bool is_cdata = text->CData();
            
            text->SetCData(false);
            bool is_not_cdata = text->CData();
        }
        
        // Test text with XML-sensitive content
        std::vector<std::string> xml_sensitive_text = {
            "<script>alert('xss')</script>",
            "&lt;escaped&gt;content",
            "]]>",                       // CDATA break
            "<![CDATA[nested cdata]]>",
            "<?xml-stylesheet href=\"malicious.css\"?>",
            std::string(100000, 'x'),   // Very large text
            text_content + "]]>" + text_content,  // Fuzzer data with CDATA break
        };
        
        for (const auto& sensitive_text : xml_sensitive_text) {
            tinyxml2::XMLText* xml_text = doc.NewText(sensitive_text.c_str());
            if (xml_text) {
                const char* xml_text_value = xml_text->Value();
                
                // Test both CDATA and regular text modes
                xml_text->SetCData(true);
                bool cdata_mode = xml_text->CData();
                
                xml_text->SetCData(false);
                bool text_mode = !xml_text->CData();
                
                // Test if content is properly handled in both modes
                if (xml_text_value) {
                    volatile bool has_cdata_end = (strstr(xml_text_value, "]]>") != nullptr);
                    volatile bool has_xml_chars = (strstr(xml_text_value, "<") != nullptr);
                }
            }
        }
        
        // Test NewText with null
        tinyxml2::XMLText* null_text = doc.NewText(nullptr);
        if (null_text) {
            const char* null_text_value = null_text->Value();
        }
    }
    
    // 4. Test NewDeclaration with malicious declaration content
    {
        // Test basic NewDeclaration (can be null for default declaration)
        tinyxml2::XMLDeclaration* decl = doc.NewDeclaration(nullptr);
        if (decl) {
            const char* decl_value = decl->Value();
            if (decl_value) {
                volatile size_t decl_len = strlen(decl_value);
            }
        }
        
        // Test declaration with custom content
        if (!declaration_content.empty()) {
            tinyxml2::XMLDeclaration* custom_decl = doc.NewDeclaration(declaration_content.c_str());
            if (custom_decl) {
                const char* custom_decl_value = custom_decl->Value();
                if (custom_decl_value) {
                    volatile size_t custom_len = strlen(custom_decl_value);
                }
            }
        }
        
        // Test dangerous declaration content
        std::vector<std::string> dangerous_declarations = {
            "version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><!DOCTYPE html>",
            "version=\"1.0\"?><script>alert('xss')</script>",
            "version=\"1.0\" encoding=\"" + fuzzer_content + "\"",
            std::string(10000, 'a'),    // Very long declaration
            "version=\"1.0\"?>\n<?xml-stylesheet href=\"malicious.xsl\"?>",
        };
        
        for (const auto& dangerous_decl : dangerous_declarations) {
            tinyxml2::XMLDeclaration* danger_decl = doc.NewDeclaration(dangerous_decl.c_str());
            if (danger_decl) {
                const char* danger_decl_value = danger_decl->Value();
                if (danger_decl_value) {
                    // Check if dangerous content was properly handled
                    volatile bool has_pi_end = (strstr(danger_decl_value, "?>") != nullptr);
                    volatile bool has_script = (strstr(danger_decl_value, "script") != nullptr);
                }
            }
        }
    }
    
    // 5. Test NewUnknown with various unknown node content
    {
        // Test basic NewUnknown
        tinyxml2::XMLUnknown* unknown = doc.NewUnknown(unknown_content.c_str());
        if (unknown) {
            const char* unknown_value = unknown->Value();
            if (unknown_value) {
                volatile size_t unknown_len = strlen(unknown_value);
            }
        }
        
        // Test unknown with potentially problematic content
        std::vector<std::string> problematic_unknown = {
            "DOCTYPE html",
            "xml-stylesheet href=\"malicious.xsl\"",
            "ENTITY xxe SYSTEM \"file:///etc/passwd\"",
            "NOTATION dangerous SYSTEM \"malicious.exe\"",
            unknown_content + ">" + unknown_content,
            std::string(50000, 'u'),    // Very large unknown content
        };
        
        for (const auto& problematic : problematic_unknown) {
            tinyxml2::XMLUnknown* problem_unknown = doc.NewUnknown(problematic.c_str());
            if (problem_unknown) {
                const char* problem_value = problem_unknown->Value();
                if (problem_value) {
                    volatile bool has_entity = (strstr(problem_value, "ENTITY") != nullptr);
                    volatile bool has_system = (strstr(problem_value, "SYSTEM") != nullptr);
                }
            }
        }
        
        // Test NewUnknown with null
        tinyxml2::XMLUnknown* null_unknown = doc.NewUnknown(nullptr);
        if (null_unknown) {
            const char* null_unknown_value = null_unknown->Value();
        }
    }
    
    // 6. Test InsertNew* convenience functions with extreme cases
    {
        tinyxml2::XMLElement* root = doc.NewElement("root");
        if (root) {
            doc.InsertEndChild(root);
            
            // Test InsertNew* functions with extreme inputs
            for (size_t i = 0; i < std::min(size_t(20), size / 100); ++i) {
                std::string indexed_name = "element_" + std::to_string(i);
                
                // Test InsertNewChildElement
                tinyxml2::XMLElement* insert_elem = root->InsertNewChildElement(indexed_name.c_str());
                if (insert_elem) {
                    // Test InsertNewComment within element
                    std::string indexed_comment = "comment_" + std::to_string(i) + "_" + 
                                                 fuzzer_content.substr(i % size, std::min(size_t(10), size - (i % size)));
                    tinyxml2::XMLComment* insert_comment = insert_elem->InsertNewComment(indexed_comment.c_str());
                    
                    // Test InsertNewText within element
                    std::string indexed_text = "text_" + std::to_string(i) + "_" + 
                                              fuzzer_content.substr((i * 3) % size, std::min(size_t(10), size - ((i * 3) % size)));
                    tinyxml2::XMLText* insert_text = insert_elem->InsertNewText(indexed_text.c_str());
                    
                    // Test InsertNewDeclaration (note: declarations typically go at document level)
                    std::string indexed_decl = "version=\"1." + std::to_string(i) + "\"";
                    tinyxml2::XMLDeclaration* insert_decl = insert_elem->InsertNewDeclaration(indexed_decl.c_str());
                    
                    // Test InsertNewUnknown
                    std::string indexed_unknown = "unknown_" + std::to_string(i);
                    tinyxml2::XMLUnknown* insert_unknown = insert_elem->InsertNewUnknown(indexed_unknown.c_str());
                }
            }
        }
    }
    
    // 7. Test memory pressure with many factory calls
    {
        // Create many nodes to test memory management
        std::vector<tinyxml2::XMLElement*> elements;
        std::vector<tinyxml2::XMLText*> texts;
        std::vector<tinyxml2::XMLComment*> comments;
        
        size_t max_nodes = std::min(size_t(1000), size * 2);
        
        for (size_t i = 0; i < max_nodes; ++i) {
            // Create different types of nodes
            std::string node_name = "node_" + std::to_string(i);
            
            tinyxml2::XMLElement* elem = doc.NewElement(node_name.c_str());
            if (elem) {
                elements.push_back(elem);
            }
            
            std::string text_data = "text_" + std::to_string(i);
            tinyxml2::XMLText* text = doc.NewText(text_data.c_str());
            if (text) {
                texts.push_back(text);
            }
            
            std::string comment_data = "comment_" + std::to_string(i);
            tinyxml2::XMLComment* comment = doc.NewComment(comment_data.c_str());
            if (comment) {
                comments.push_back(comment);
            }
            
            // Stop if we're not getting valid nodes (memory exhaustion)
            if (!elem && !text && !comment) break;
        }
        
        // Test accessing the created nodes
        for (auto elem : elements) {
            if (elem) {
                const char* name = elem->Name();
                if (name) {
                    volatile size_t len = strlen(name);
                }
            }
        }
        
        // Memory will be cleaned up when doc is destroyed
    }
    
    return 0;
}