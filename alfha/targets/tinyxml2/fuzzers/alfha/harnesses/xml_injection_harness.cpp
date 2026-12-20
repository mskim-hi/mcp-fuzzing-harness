#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 512 * 1024) return 0;
    
    // Null-terminate the input
    char* xml_data = new char[size + 1];
    memcpy(xml_data, data, size);
    xml_data[size] = '\0';
    
    tinyxml2::XMLDocument doc;
    
    // Test parsing of potentially malicious XML constructs:
    // - XXE attacks (external entity references)
    // - Billion laughs attack (recursive entity expansion)
    // - CDATA injection
    // - Attribute injection
    // - Comment injection
    // - Processing instruction injection
    
    tinyxml2::XMLError result = doc.Parse(xml_data);
    
    if (result == tinyxml2::XML_SUCCESS) {
        // Test handling of parsed malicious content
        const tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            // Test deep traversal that might trigger recursion issues
            std::function<void(const tinyxml2::XMLElement*, int)> traverse = 
                [&](const tinyxml2::XMLElement* element, int depth) {
                    if (!element || depth > 100) return;  // Prevent infinite recursion
                    
                    // Test attribute parsing
                    const tinyxml2::XMLAttribute* attr = element->FirstAttribute();
                    while (attr) {
                        const char* name = attr->Name();
                        const char* value = attr->Value();
                        
                        // Test if attribute values contain injection attempts
                        if (name && value) {
                            // Test numeric conversions with potentially malicious values
                            int intVal;
                            attr->QueryIntValue(&intVal);
                            
                            double doubleVal;
                            attr->QueryDoubleValue(&doubleVal);
                        }
                        
                        attr = attr->Next();
                    }
                    
                    // Test text content extraction
                    const char* text = element->GetText();
                    if (text) {
                        // Check if text contains injection patterns
                        size_t textLen = strlen(text);
                        if (textLen > 0) {
                            // Test text modification
                            tinyxml2::XMLDocument tempDoc;
                            tinyxml2::XMLElement* tempElement = tempDoc.NewElement("temp");
                            if (tempElement) {
                                tinyxml2::XMLText* textNode = tempDoc.NewText(text);
                                if (textNode) {
                                    tempElement->InsertEndChild(textNode);
                                }
                            }
                        }
                    }
                    
                    // Recurse to children
                    const tinyxml2::XMLElement* child = element->FirstChildElement();
                    while (child) {
                        traverse(child, depth + 1);
                        child = child->NextSiblingElement();
                    }
                };
            
            traverse(root, 0);
            
            // Test serialization of potentially dangerous content
            tinyxml2::XMLPrinter printer;
            doc.Print(&printer);
            const char* serialized = printer.CStr();
            
            // Test re-parsing serialized content to check for round-trip issues
            if (serialized) {
                tinyxml2::XMLDocument doc2;
                doc2.Parse(serialized);
            }
        }
        
        // Test document modification with potentially dangerous input
        tinyxml2::XMLElement* newRoot = doc.NewElement("injected_root");
        if (newRoot) {
            // Test if we can inject dangerous content
            newRoot->SetAttribute("injected", xml_data);
            
            tinyxml2::XMLText* injectedText = doc.NewText(xml_data);
            if (injectedText) {
                newRoot->InsertEndChild(injectedText);
            }
            
            tinyxml2::XMLComment* injectedComment = doc.NewComment(xml_data);
            if (injectedComment) {
                newRoot->InsertEndChild(injectedComment);
            }
        }
    }
    
    // Test various XML declaration and DTD parsing scenarios
    // Create variations of the input with XML headers
    std::string xml_with_header = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    xml_with_header += std::string(xml_data);
    
    tinyxml2::XMLDocument doc_with_header;
    doc_with_header.Parse(xml_with_header.c_str());
    
    // Test DTD-like constructs (even though TinyXML2 doesn't fully support DTD)
    std::string xml_with_dtd = "<!DOCTYPE root SYSTEM \"file:///" + std::string(xml_data) + "\">\n<root/>";
    tinyxml2::XMLDocument doc_with_dtd;
    doc_with_dtd.Parse(xml_with_dtd.c_str());
    
    delete[] xml_data;
    return 0;
}