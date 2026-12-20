#include <cstdint>
#include <cstdlib>
#include <string>
#include <memory>
#include "json/json.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 1048576) {
        return 0;
    }
    
    if (size < sizeof(uint32_t)) {
        return 0;
    }

    static bool initialized = false;
    if (!initialized) {
        initialized = true;
    }

    const uint32_t hash_settings = static_cast<uint32_t>(data[0]) |
                                   (static_cast<uint32_t>(data[1]) << 8) |
                                   (static_cast<uint32_t>(data[2]) << 16) |
                                   (static_cast<uint32_t>(data[3]) << 24);
    const uint8_t* json_data = data + sizeof(uint32_t);
    size_t json_size = size - sizeof(uint32_t);

    Json::CharReaderBuilder builder;
    builder.settings_["failIfExtra"] = hash_settings & (1 << 0);
    builder.settings_["allowComments_"] = hash_settings & (1 << 1);
    builder.settings_["strictRoot_"] = hash_settings & (1 << 2);
    builder.settings_["allowDroppedNullPlaceholders_"] = hash_settings & (1 << 3);
    builder.settings_["allowNumericKeys_"] = hash_settings & (1 << 4);
    builder.settings_["allowSingleQuotes_"] = hash_settings & (1 << 5);
    builder.settings_["failIfExtra_"] = hash_settings & (1 << 6);
    builder.settings_["rejectDupKeys_"] = hash_settings & (1 << 7);
    builder.settings_["allowSpecialFloats_"] = hash_settings & (1 << 8);
    builder.settings_["collectComments"] = hash_settings & (1 << 9);
    builder.settings_["allowTrailingCommas_"] = hash_settings & (1 << 10);

    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    Json::Value root;
    
    const char* json_str = reinterpret_cast<const char*>(json_data);
    JSONCPP_STRING err;
    
#if JSON_USE_EXCEPTION
    try {
#endif
        reader->parse(json_str, json_str + json_size, &root, &err);
#if JSON_USE_EXCEPTION
    } catch (const Json::Exception&) {
    }
#endif

    return 0;
}