#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "tinyxml2.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 1024 * 1024) return 0;  // Limit size for performance
    
    // Create XML content from fuzzer input
    std::string xml_content(reinterpret_cast<const char*>(data), size);
    
    tinyxml2::XMLDocument doc;
    
    // Parse the input first
    tinyxml2::XMLError parse_result = doc.Parse(xml_content.c_str());
    
    if (parse_result != tinyxml2::XML_SUCCESS) {
        // If parsing fails, create a simple document with the input as text
        doc.Clear();
        tinyxml2::XMLElement* root = doc.NewElement("fuzz_root");
        if (root) {
            doc.InsertEndChild(root);
            
            // Test setting potentially dangerous text content
            tinyxml2::XMLText* text = doc.NewText(xml_content.c_str());
            if (text) {
                root->InsertEndChild(text);
                
                // Test CDATA with potentially malicious content
                text->SetCData(true);
            }
            
            // Test attributes with fuzzer data
            root->SetAttribute("fuzz_attr", xml_content.c_str());
        }
    }
    
    // Test SaveFile vulnerabilities
    
    // 1. Test SaveFile with normal filename
    {
        char temp_filename[] = "/tmp/tinyxml2_save_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            close(fd);
            
            // Test SaveFile with compact=false
            tinyxml2::XMLError save_result1 = doc.SaveFile(temp_filename, false);
            
            // Test SaveFile with compact=true  
            tinyxml2::XMLError save_result2 = doc.SaveFile(temp_filename, true);
            
            // Test if file was created and has reasonable size
            struct stat st;
            if (stat(temp_filename, &st) == 0) {
                // Check if file size is reasonable (not too large)
                if (st.st_size < 10 * 1024 * 1024) {  // 10MB limit
                    // Try to read back the file to test round-trip
                    tinyxml2::XMLDocument read_doc;
                    read_doc.LoadFile(temp_filename);
                }
            }
            
            unlink(temp_filename);
        }
    }
    
    // 2. Test SaveFile with FILE pointer
    {
        char temp_filename[] = "/tmp/tinyxml2_file_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            FILE* fp = fdopen(fd, "w");
            if (fp) {
                // Test SaveFile with FILE pointer
                tinyxml2::XMLError save_result = doc.SaveFile(fp, false);
                fclose(fp);
                
                // Test reading back
                tinyxml2::XMLDocument read_doc;
                read_doc.LoadFile(temp_filename);
            } else {
                close(fd);
            }
            unlink(temp_filename);
        }
    }
    
    // 3. Test SaveFile with potentially dangerous filenames (path traversal)
    {
        // Extract part of fuzzer data to create filename
        size_t name_len = std::min(size_t(32), size / 4);
        if (name_len > 0) {
            std::string dangerous_filename(reinterpret_cast<const char*>(data), name_len);
            
            // Sanitize to prevent actual filesystem damage while testing parsing logic
            for (char& c : dangerous_filename) {
                if (c == '\0' || c == '/' || c == '\\' || c < 32 || c > 126) {
                    c = '_';
                }
            }
            
            // Prefix with safe temp directory
            std::string safe_filename = "/tmp/safe_" + dangerous_filename;
            
            // Attempt to save (this tests filename processing logic)
            tinyxml2::XMLError result = doc.SaveFile(safe_filename.c_str());
            
            // Clean up if file was created
            unlink(safe_filename.c_str());
        }
    }
    
    // 4. Test SaveFile error conditions
    {
        // Test SaveFile with invalid/inaccessible path
        doc.SaveFile("/root/inaccessible_file.xml");  // Should fail gracefully
        doc.SaveFile("/dev/null/impossible.xml");     // Should fail gracefully
        
        // Test with very long filename
        std::string long_filename = "/tmp/";
        long_filename.append(4096, 'a');  // Very long filename
        doc.SaveFile(long_filename.c_str());
    }
    
    // 5. Test SaveFile with modified document during saving
    {
        char temp_filename[] = "/tmp/tinyxml2_mod_XXXXXX";
        int fd = mkstemp(temp_filename);
        if (fd != -1) {
            close(fd);
            
            // Modify document while testing save
            tinyxml2::XMLElement* root = doc.RootElement();
            if (root) {
                // Add more content with fuzzer data
                tinyxml2::XMLElement* new_elem = doc.NewElement("dynamic");
                if (new_elem) {
                    new_elem->SetAttribute("data", xml_content.c_str());
                    root->InsertEndChild(new_elem);
                }
            }
            
            // Test save
            doc.SaveFile(temp_filename);
            
            unlink(temp_filename);
        }
    }
    
    // 6. Test Print functionality (used internally by SaveFile)
    {
        tinyxml2::XMLPrinter printer;
        doc.Print(&printer);
        
        const char* printed = printer.CStr();
        if (printed) {
            size_t printed_size = printer.CStrSize();
            
            // Test re-parsing the printed output
            tinyxml2::XMLDocument reparse_doc;
            reparse_doc.Parse(printed);
            
            // Test round-trip consistency
            if (reparse_doc.Error() == false) {
                tinyxml2::XMLPrinter reprint;
                reparse_doc.Print(&reprint);
            }
        }
    }
    
    return 0;
}