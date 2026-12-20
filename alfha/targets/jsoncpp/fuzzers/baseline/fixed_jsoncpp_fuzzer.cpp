// Fixed JsonCpp fuzzer that ensures meaningful coverage
// Based on JsonCpp's original fuzz.cpp with improvements for libFuzzer

#include <cstdint>
#include <json/config.h>
#include <json/json.h>
#include <memory>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Minimum size to ensure we have settings + meaningful JSON
  if (size < 6) {
    return 0;
  }

  Json::CharReaderBuilder builder;

  const uint32_t hash_settings = static_cast<uint32_t>(data[0]) |
                                 (static_cast<uint32_t>(data[1]) << 8) |
                                 (static_cast<uint32_t>(data[2]) << 16) |
                                 (static_cast<uint32_t>(data[3]) << 24);
  data += sizeof(uint32_t);
  size -= sizeof(uint32_t);

  // Configure reader settings based on hash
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
  const auto data_str = reinterpret_cast<const char*>(data);
  
#if JSON_USE_EXCEPTION
  try {
#endif // JSON_USE_EXCEPTION
    bool success = reader->parse(data_str, data_str + size, &root, nullptr);
    
    // Perform additional operations to exercise more code paths
    if (success && !root.isNull()) {
      // Exercise writer functionality
      Json::StreamWriterBuilder writer_builder;
      writer_builder["indentation"] = "";
      std::unique_ptr<Json::StreamWriter> writer(writer_builder.newStreamWriter());
      
      // Test value operations
      if (root.isObject()) {
        for (const auto& key : root.getMemberNames()) {
          Json::Value val = root[key];
          if (val.isString()) {
            val.asString();
          } else if (val.isInt()) {
            val.asInt();
          } else if (val.isDouble()) {
            val.asDouble();
          } else if (val.isBool()) {
            val.asBool();
          }
        }
      } else if (root.isArray()) {
        for (Json::ArrayIndex i = 0; i < root.size(); ++i) {
          Json::Value val = root[i];
          if (val.isString()) {
            val.asString();
          }
        }
      }
    }
    
#if JSON_USE_EXCEPTION
  } catch (Json::Exception const&) {
    // Expected for invalid JSON
  }
#endif // JSON_USE_EXCEPTION

  return 0;
}