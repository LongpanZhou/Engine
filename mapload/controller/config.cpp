// ---------------------------------------------------------------------------
// controller/config.cpp - minimal mapload.json reader.
//
// The file is a flat JSON object; nested values are accepted and ignored so a
// future schema does not break old loaders. Only the fields in Config are read.
//
// Parser owns its input so a temporary string remains valid. The copy is
// bounded by the JSON size.
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include "controller.h"
#include "pure.h"
#include "inhouse_format.h"
#include "inhouse_file.h"
#include "config.h"

namespace mapload {

namespace {

MAPLOAD_OBF(kParseError, "parse error");
MAPLOAD_OBF(kExpectedAfterKey, "expected ':' after key '");
MAPLOAD_OBF(kExpectedColon, "expected ':'");
MAPLOAD_OBF(kLineColFmt, "line %d, col %d: ");
MAPLOAD_OBF(kKeyDriver, "driver");
MAPLOAD_OBF(kKeyProviders, "providers");
MAPLOAD_OBF(kKeyProvider, "provider");
MAPLOAD_OBF(kKeyReader, "reader");
MAPLOAD_OBF(kKeyWriter, "writer");
MAPLOAD_OBF(kKeyOracle, "oracle");
MAPLOAD_OBF(kKeyFile, "file");
MAPLOAD_OBF(kKeySha256, "sha256");
MAPLOAD_OBF(kKeyService, "service");
MAPLOAD_OBF(kKeyDevice, "device");
MAPLOAD_OBF(kKeyKeepProvider, "keep_provider");
MAPLOAD_OBF(kKeyCanary, "canary");
MAPLOAD_OBF(kKeyVerify, "verify");
MAPLOAD_OBF(kKeyPauseAfterMap, "pause_after_map");
MAPLOAD_OBF(kJsonTrue, "true");
MAPLOAD_OBF(kJsonFalse, "false");
MAPLOAD_OBF(kJsonNull, "null");

template <size_t N>
static std::string ObfText(const obf::Ascii<N>& lit)
{
    char buf[N];
    DecodeLogFmt(buf, lit.b, N);
    return std::string(buf);
}

class Parser
{
public:
    explicit Parser(std::string text) : m_text(std::move(text)) {}

    bool ParseObject(Config& cfg)
    {
        SkipWs();
        if (!Consume('{')) return Fail(ObfText(kParseError));
        SkipWs();
        if (Consume('}')) return true;

        for (;;)
        {
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (!Consume(':')) return Fail(ObfText(kExpectedAfterKey) + key + "'");
            SkipWs();

            if (key == ObfText(kKeyDriver))
            {
                if (!ParseString(cfg.driver)) return false;
            }
            else if (key == ObfText(kKeyProviders))
            {
                if (!ParseStringArray(cfg.providers)) return false;
            }
            else if (key == ObfText(kKeyProvider))
            {
                if (!ParseProviderObject(cfg.provider)) return false;
            }
            else if (key == ObfText(kKeyKeepProvider))
            {
                if (!ParseBool(cfg.keepProvider)) return false;
            }
            else if (key == ObfText(kKeyCanary))
            {
                if (!ParseBool(cfg.canary)) return false;
            }
            else if (key == ObfText(kKeyVerify))
            {
                if (!ParseBool(cfg.verify)) return false;
            }
            else if (key == ObfText(kKeyPauseAfterMap))
            {
                if (!ParseBool(cfg.pauseAfterMap)) return false;
            }
            else
            {
                if (!SkipValue()) return false;
            }

            SkipWs();
            if (Consume('}')) return true;
            if (!Consume(',')) return Fail(ObfText(kParseError));
            SkipWs();
        }
    }

    const std::string& Error() const { return m_error; }

private:
    template <size_t N>
    bool MatchWord(const obf::Ascii<N>& lit) const
    {
        char buf[N];
        DecodeLogFmt(buf, lit.b, N);
        return m_text.compare(m_pos, N - 1, buf) == 0;
    }

    bool Fail(const std::string& what)
    {
        if (m_error.empty())
        {
            int line = 1, col = 1;
            for (size_t i = 0; i < m_pos && i < m_text.size(); ++i)
            {
                if (m_text[i] == '\n') { ++line; col = 1; }
                else ++col;
            }
            char where[64];
            char lineFmt[sizeof(kLineColFmt.b)];
            DecodeLogFmt(lineFmt, kLineColFmt.b, sizeof(lineFmt));
            inh::FormatS(where, sizeof(where), lineFmt, line, col);
            m_error = where + what;
        }
        return false;
    }

    void SkipWs()
    {
        while (m_pos < m_text.size() &&
               (m_text[m_pos] == ' ' || m_text[m_pos] == '\t' ||
                m_text[m_pos] == '\r' || m_text[m_pos] == '\n'))
            ++m_pos;
    }

    bool Peek(char& c) const
    {
        if (m_pos >= m_text.size()) return false;
        c = m_text[m_pos];
        return true;
    }

    bool Consume(char c)
    {
        if (m_pos < m_text.size() && m_text[m_pos] == c) { ++m_pos; return true; }
        return false;
    }

    bool ParseString(std::string& out)
    {
        if (!Consume('"')) return Fail(ObfText(kParseError));
        out.clear();
        while (m_pos < m_text.size())
        {
            const char c = m_text[m_pos++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }

            if (m_pos >= m_text.size()) return Fail(ObfText(kParseError));
            const char e = m_text[m_pos++];
            switch (e)
            {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u':
                // Keep it simple: only ASCII \u00XX escapes are meaningful here.
                if (m_pos + 4 > m_text.size()) return Fail(ObfText(kParseError));
                {
                    unsigned value = 0;
                    for (int i = 0; i < 4; ++i)
                    {
                        const char h = m_text[m_pos++];
                        value <<= 4;
                        if (h >= '0' && h <= '9') value |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') value |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') value |= (unsigned)(h - 'A' + 10);
                        else return Fail(ObfText(kParseError));
                    }
                    out.push_back(value < 0x80 ? (char)value : '?');
                }
                break;
            default:
                return Fail(ObfText(kParseError));
            }
        }
        return Fail(ObfText(kParseError));
    }

    bool ParseBool(bool& out)
    {
        if (MatchWord(kJsonTrue))  { m_pos += 4; out = true;  return true; }
        if (MatchWord(kJsonFalse)) { m_pos += 5; out = false; return true; }
        return Fail(ObfText(kParseError));
    }

    // Consume the number characters at the cursor: the decimal/float set
    // SkipValue ignores. Fails when the cursor does not advance.
    bool ScanNumber(const char* what)
    {
        const size_t start = m_pos;
        while (m_pos < m_text.size())
        {
            const unsigned char c = static_cast<unsigned char>(m_text[m_pos]);
            const bool accepted = isdigit(c) != 0 || c == '-' || c == '+' ||
                                  c == '.' || c == 'e' || c == 'E';
            if (!accepted) break;
            ++m_pos;
        }
        if (start == m_pos) return Fail(what);
        return true;
    }

    bool ParseProviderRole(ProviderRoleConfig& role)
    {
        SkipWs();
        if (!Consume('{')) return Fail(ObfText(kParseError));
        SkipWs();
        if (Consume('}')) return true;

        for (;;)
        {
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (!Consume(':')) return Fail(ObfText(kExpectedAfterKey) + key + "'");
            SkipWs();

            if (key == ObfText(kKeyFile))
            {
                if (!ParseString(role.file)) return false;
            }
            else if (key == ObfText(kKeySha256))
            {
                if (!ParseString(role.sha256)) return false;
            }
            else if (key == ObfText(kKeyService))
            {
                if (!ParseString(role.service)) return false;
            }
            else if (key == ObfText(kKeyDevice))
            {
                if (!ParseString(role.device)) return false;
            }
            else
            {
                if (!SkipValue()) return false;
            }

            SkipWs();
            if (Consume('}')) return true;
            if (!Consume(',')) return Fail(ObfText(kParseError));
            SkipWs();
        }
    }

    bool ParseProviderObject(ProviderConfig& provider)
    {
        if (!Consume('{')) return Fail(ObfText(kParseError));
        SkipWs();
        if (Consume('}')) return true;

        for (;;)
        {
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (!Consume(':')) return Fail(ObfText(kExpectedAfterKey) + key + "'");
            SkipWs();

            if (key == ObfText(kKeyReader))
            {
                if (!ParseProviderRole(provider.reader)) return false;
            }
            else if (key == ObfText(kKeyWriter))
            {
                if (!ParseProviderRole(provider.writer)) return false;
            }
            else if (key == ObfText(kKeyOracle))
            {
                if (!ParseProviderRole(provider.oracle)) return false;
            }
            else
            {
                if (!SkipValue()) return false;
            }

            SkipWs();
            if (Consume('}')) return true;
            if (!Consume(',')) return Fail(ObfText(kParseError));
            SkipWs();
        }
    }

    bool ParseStringArray(std::vector<std::string>& out)
    {
        out.clear();
        if (!Consume('[')) return Fail(ObfText(kParseError));
        SkipWs();
        if (Consume(']')) return true;

        for (;;)
        {
            std::string item;
            if (!ParseString(item)) return false;
            out.push_back(item);
            SkipWs();
            if (Consume(']')) return true;
            if (!Consume(',')) return Fail(ObfText(kParseError));
            SkipWs();
        }
    }

    bool SkipValue()
    {
        SkipWs();
        char c = 0;
        if (!Peek(c)) return Fail(ObfText(kParseError));
        if (c == '"') { std::string ignored; return ParseString(ignored); }
        if (c == '[')
        {
            ++m_pos;
            SkipWs();
            if (Consume(']')) return true;
            for (;;)
            {
                if (!SkipValue()) return false;
                SkipWs();
                if (Consume(']')) return true;
                if (!Consume(',')) return Fail(ObfText(kParseError));
                SkipWs();
            }
        }
        if (c == '{')
        {
            ++m_pos;
            SkipWs();
            if (Consume('}')) return true;
            for (;;)
            {
                std::string key;
                if (!ParseString(key)) return false;
                SkipWs();
                if (!Consume(':')) return Fail(ObfText(kExpectedColon));
                if (!SkipValue()) return false;
                SkipWs();
                if (Consume('}')) return true;
                if (!Consume(',')) return Fail(ObfText(kParseError));
                SkipWs();
            }
        }
        if (MatchWord(kJsonTrue))  { m_pos += 4; return true; }
        if (MatchWord(kJsonFalse)) { m_pos += 5; return true; }
        if (MatchWord(kJsonNull))  { m_pos += 4; return true; }

        return ScanNumber(ObfText(kParseError).c_str());
    }

    std::string m_text;
    size_t      m_pos = 0;
    std::string m_error;
};

static void LogConfigPath(const std::string& path)
{
    MAPLOAD_LOGF("[*] config: %s", path.c_str());
}

static bool ReadAll(const std::string& path, std::string& out)
{
    // Read through the in-house NtCreateFile/NtReadFile layer: the mini-CRT
    // build has no UCRT fstream/locale machinery.
    std::vector<uint8_t> bytes;
    if (!inh::ReadFileAll(path.c_str(), bytes)) return false;
    out.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return true;
}

static std::string ExeDir()
{
    char path[MAX_PATH] = {};
    ModuleFileNameA(path, MAX_PATH);
    if (char* sep = strrchr(path, '\\')) *sep = 0;
    return path;
}

static bool ParseFile(const std::string& path, Config& cfg)
{
    std::string text;
    if (!ReadAll(path, text))
    {
        MAPLOAD_LOGF("[-] config: cannot read %s", path.c_str());
        return false;
    }
    if (text.size() >= 3 &&
        (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB &&
        (unsigned char)text[2] == 0xBF)
        text.erase(0, 3);

    Parser parser(std::move(text));
    if (!parser.ParseObject(cfg))
    {
        MAPLOAD_LOGF("[-] config: %s: %s", path.c_str(), parser.Error().c_str());
        return false;
    }
    cfg.loaded = true;
    cfg.path = path;
    return true;
}

} // namespace

bool LoadConfig(const std::string& explicitPath, Config& cfg)
{
    if (!explicitPath.empty())
    {
#ifdef MAPLOAD_JOB_ONLY
        std::string resolved = explicitPath;
        if (!IsAbsolutePath(resolved))
            resolved = ExeDir() + "\\" + resolved;
        if (!ParseFile(resolved, cfg)) return false;
#else
        if (!ParseFile(explicitPath, cfg)) return false;
#endif
        LogConfigPath(cfg.path);
        return true;
    }

    MAPLOAD_OBF(kCfgLeaf, "\\mapload.json");
    const std::string cfgLeaf = kCfgLeaf.Str();
#ifdef MAPLOAD_JOB_ONLY
    // Product package config is only looked up next to the executable.
    const std::string path = ExeDir() + cfgLeaf;
    const DWORD attr = inh::GetFileAttributesA(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY))
    {
        if (!ParseFile(path, cfg)) return false;
        LogConfigPath(cfg.path);
    }
    return true;
#else
    char root[MAX_PATH] = {};
    WorkspaceRoot(root, sizeof(root));

    const std::string candidates[] = {
        std::string(root) + cfgLeaf,
        ExeDir() + cfgLeaf,
    };

    for (const std::string& path : candidates)
    {
        const DWORD attr = inh::GetFileAttributesA(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY))
            continue;
        if (!ParseFile(path, cfg)) return false;
        LogConfigPath(cfg.path);
        return true;
    }
    return true;
#endif
}

} // namespace mapload
