#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <climits>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    
    tinyxml2::XMLDocument doc;
    tinyxml2::XMLElement* element = doc.NewElement("test");
    if (!element) return 0;
    
    doc.InsertEndChild(element);
    
    // Create attribute with fuzzer data as value
    std::string attr_value(reinterpret_cast<const char*>(data), size);
    
    // Test setting various attribute types with potentially malicious data
    element->SetAttribute("string_attr", attr_value.c_str());
    
    // Try to parse as different numeric types - potential overflow/underflow
    int intVal;
    if (element->QueryIntAttribute("string_attr", &intVal) == tinyxml2::XML_SUCCESS) {
        // Successfully parsed as int, test edge cases
        element->SetAttribute("parsed_int", intVal);
    }
    
    unsigned uintVal;
    if (element->QueryUnsignedAttribute("string_attr", &uintVal) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_uint", uintVal);
    }
    
    int64_t int64Val;
    if (element->QueryInt64Attribute("string_attr", &int64Val) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_int64", int64Val);
    }
    
    uint64_t uint64Val;
    if (element->QueryUnsigned64Attribute("string_attr", &uint64Val) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_uint64", uint64Val);
    }
    
    bool boolVal;
    if (element->QueryBoolAttribute("string_attr", &boolVal) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_bool", boolVal);
    }
    
    double doubleVal;
    if (element->QueryDoubleAttribute("string_attr", &doubleVal) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_double", doubleVal);
    }
    
    float floatVal;
    if (element->QueryFloatAttribute("string_attr", &floatVal) == tinyxml2::XML_SUCCESS) {
        element->SetAttribute("parsed_float", floatVal);
    }
    
    // Test attribute access and manipulation
    const tinyxml2::XMLAttribute* attr = element->FirstAttribute();
    while (attr) {
        // Test attribute value conversion
        int testInt;
        attr->QueryIntValue(&testInt);
        
        unsigned testUint;
        attr->QueryUnsignedValue(&testUint);
        
        int64_t testInt64;
        attr->QueryInt64Value(&testInt64);
        
        uint64_t testUint64;
        attr->QueryUnsigned64Value(&testUint64);
        
        bool testBool;
        attr->QueryBoolValue(&testBool);
        
        double testDouble;
        attr->QueryDoubleValue(&testDouble);
        
        float testFloat;
        attr->QueryFloatValue(&testFloat);
        
        // Test convenience methods that might have different parsing logic
        element->IntAttribute(attr->Name(), 0);
        element->UnsignedAttribute(attr->Name(), 0);
        element->Int64Attribute(attr->Name(), 0);
        element->Unsigned64Attribute(attr->Name(), 0);
        element->BoolAttribute(attr->Name(), false);
        element->DoubleAttribute(attr->Name(), 0.0);
        element->FloatAttribute(attr->Name(), 0.0f);
        
        attr = attr->Next();
    }
    
    return 0;
}