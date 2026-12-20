#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <unistd.h>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 512 * 1024) return 0;  // Avoid too large inputs
    
    // Create temporary file with fuzzer input
    char temp_filename[] = "/tmp/tinyxml2_fuzz_XXXXXX";
    int fd = mkstemp(temp_filename);
    if (fd == -1) return 0;
    
    // Write fuzzer data to temp file
    if (write(fd, data, size) != static_cast<ssize_t>(size)) {
        close(fd);
        unlink(temp_filename);
        return 0;
    }
    close(fd);
    
    tinyxml2::XMLDocument doc;
    
    // Test LoadFile function - potential path traversal and buffer overflow
    tinyxml2::XMLError result = doc.LoadFile(temp_filename);
    
    // If loading succeeds, test document manipulation
    if (result == tinyxml2::XML_SUCCESS) {
        tinyxml2::XMLElement* root = doc.RootElement();
        if (root) {
            // Test element modification
            root->SetValue("fuzzed_root");
            
            // Test attribute setting with different types
            root->SetAttribute("int_attr", 12345);
            root->SetAttribute("uint_attr", 54321U);
            root->SetAttribute("int64_attr", static_cast<int64_t>(1234567890123LL));
            root->SetAttribute("uint64_attr", static_cast<uint64_t>(9876543210987ULL));
            root->SetAttribute("bool_attr", true);
            root->SetAttribute("double_attr", 3.14159);
            root->SetAttribute("float_attr", 2.718f);
            root->SetAttribute("string_attr", "fuzzed_value");
            
            // Test child manipulation
            tinyxml2::XMLElement* newElement = doc.NewElement("fuzzed_element");
            if (newElement) {
                root->InsertEndChild(newElement);
                
                tinyxml2::XMLText* newText = doc.NewText("fuzzed_text");
                if (newText) {
                    newElement->InsertEndChild(newText);
                }
                
                tinyxml2::XMLComment* newComment = doc.NewComment("fuzzed comment");
                if (newComment) {
                    root->InsertEndChild(newComment);
                }
            }
            
            // Test saving to verify serialization doesn't crash
            char save_filename[] = "/tmp/tinyxml2_save_XXXXXX";
            int save_fd = mkstemp(save_filename);
            if (save_fd != -1) {
                close(save_fd);
                doc.SaveFile(save_filename);
                unlink(save_filename);
            }
        }
    }
    
    // Cleanup
    unlink(temp_filename);
    return 0;
}