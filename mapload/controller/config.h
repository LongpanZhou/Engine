#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace mapload {

// One provider role identity supplied by local configuration. The loader has no
// built-in provider filenames, hashes, service names, or device paths.
struct ProviderRoleConfig
{
    std::string file;      // .sys basename resolved under the provider lookup order
    std::string sha256;    // 64-hex whole-file SHA-256 pin
    std::string service;   // SCM service name used for load/unload
    std::string device;    // optional full device path; derived from service if empty
};

struct ProviderConfig
{
    ProviderRoleConfig reader;   // live nt export/self-map reader
    ProviderRoleConfig writer;   // PTE writer/copy primitive
    ProviderRoleConfig oracle;   // locked-page physical-address oracle

    bool Complete() const
    {
        return !reader.file.empty() && !reader.sha256.empty() && !reader.service.empty() &&
               !writer.file.empty() && !writer.sha256.empty() && !writer.service.empty() &&
               !oracle.file.empty() && !oracle.sha256.empty() && !oracle.service.empty();
    }
};

// Optional mapload.json. All fields are optional; missing fields keep the
// built-in defaults. CLI flags override the file.
struct Config
{
    bool        loaded = false;
    std::string path;

    std::string              driver;      // absolute, or relative to the workspace root
    std::vector<std::string> providers;   // ordered failover list
    ProviderConfig           provider;    // local provider role identities
    bool                     keepProvider = false;
    bool                     canary = false;
    bool                     verify = false;
    bool                     pauseAfterMap = false;
};

// explicitPath empty => search <workspace>\mapload.json, then <exe dir>\mapload.json.
// Returns false when the explicit file cannot be read/parsed, or when a
// discovered mapload.json exists but cannot be read/parsed. A missing discovered
// file is not an error.
bool LoadConfig(const std::string& explicitPath, Config& cfg);

} // namespace mapload
