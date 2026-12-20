#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 1024 * 1024) return 0;  // Avoid too large inputs
    
    // Null-terminate the input to create valid C string
    char* xml_data = new char[size + 1];
    memcpy(xml_data, data, size);
    xml_data[size] = '\0';
    
    tinyxml2::XMLDocument doc;
    
    // Test Parse function - primary vulnerability target
    doc.Parse(xml_data, size);
    
    // If parsing succeeds, test some basic operations
    if (doc.Error() == tinyxml2::XML_SUCCESS) {
        const tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            // Test navigation functions
            root->FirstChildElement();
            root->GetText();
            
            // Test attribute access
            const tinyxml2::XMLAttribute* attr = root->FirstAttribute();
            if (attr) {
                attr->Name();
                attr->Value();
                
                // Test type conversion functions - potential integer overflow
                int intVal;
                attr->QueryIntValue(&intVal);
                
                unsigned uintVal;
                attr->QueryUnsignedValue(&uintVal);
                
                int64_t int64Val;
                attr->QueryInt64Value(&int64Val);
                
                uint64_t uint64Val;
                attr->QueryUnsigned64Value(&uint64Val);
                
                bool boolVal;
                attr->QueryBoolValue(&boolVal);
                
                double doubleVal;
                attr->QueryDoubleValue(&doubleVal);
                
                float floatVal;
                attr->QueryFloatValue(&floatVal);
            }
        }
    }
    
    delete[] xml_data;
    return 0;
}