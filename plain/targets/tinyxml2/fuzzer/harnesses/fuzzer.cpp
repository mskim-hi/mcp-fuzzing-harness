#include "../../target/tinyxml2.h"
#include <cstdint>
#include <cstring>

using namespace tinyxml2;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size > 1048576) {
        return 0;
    }
    
    if (Size == 0) {
        return 0;
    }
    
    char *xml_data = new char[Size + 1];
    memcpy(xml_data, Data, Size);
    xml_data[Size] = '\0';
    
    XMLDocument doc;
    XMLError result = doc.Parse(xml_data, Size);
    
    if (result == XML_SUCCESS) {
        XMLPrinter printer;
        doc.Print(&printer);
        const char* output = printer.CStr();
        (void)output;
    }
    
    delete[] xml_data;
    return 0;
}