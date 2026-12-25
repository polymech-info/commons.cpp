#include "atomic_write.hpp"

#include <cstdio>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#    ifndef NOMINMAX
#        define NOMINMAX
#    endif
#    include <io.h>
#    include <windows.h>
#else
#    include <fcntl.h>
#    include <unistd.h>
#endif

namespace media::fs {
namespace {

thread_local const AtomicWriteHooks* g_write_probe = nullptr;

bool write_temp(const std::filesystem::path& tmp, std::string_view bytes, std::string& err)
{
#if defined(_WIN32)
    FILE* fp = _wfopen(tmp.c_str(), L"wb");
#else
    FILE* fp = std::fopen(tmp.string().c_str(), "wb");
#endif
    if (!fp) {
        err = "could not write the temp file";
        return false;
    }
    bool wrote = bytes.empty() || std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    if (wrote && std::fflush(fp) != 0)
        wrote = false;
#if defined(_WIN32)
    if (wrote && _commit(_fileno(fp)) != 0)
        wrote = false;
#else
    if (wrote && fsync(fileno(fp)) != 0)
        wrote = false;
#endif
    std::fclose(fp);
    if (!wrote) {
        std::error_code ec;
        std::filesystem::remove(tmp, ec);
        err = "could not write the temp file";
        return false;
    }
    return true;
}

bool replace_live(const std::filesystem::path& tmp, const std::filesystem::path& path, std::string& err)
{
#if defined(_WIN32)
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return true;
        ::Sleep(10);
    }
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    err = "could not replace the file";
    return false;
#else
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::filesystem::remove(tmp, ec);
        err = "could not replace the file";
        return false;
    }
    const int dirfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd >= 0) {
        ::fsync(dirfd);
        ::close(dirfd);
    }
    return true;
#endif
}

} // namespace

ScopedAtomicWriteProbe::ScopedAtomicWriteProbe(AtomicWriteHooks hooks)
    : hooks_(std::move(hooks))
    , previous_(g_write_probe)
{
    g_write_probe = &hooks_;
}

ScopedAtomicWriteProbe::~ScopedAtomicWriteProbe()
{
    g_write_probe = previous_;
}

bool atomic_write(const std::filesystem::path& path, std::string_view bytes, std::string& err)
{
    err.clear();
    std::error_code ec;
    if (!path.parent_path().empty())
        std::filesystem::create_directories(path.parent_path(), ec);
    std::filesystem::path tmp = path;
    tmp += ".tmp";
    if (!write_temp(tmp, bytes, err))
        return false;
    if (g_write_probe && g_write_probe->before_replace) {
        if (!g_write_probe->before_replace(path, err)) {
            std::filesystem::remove(tmp, ec);
            if (err.empty())
                err = "atomic write aborted by probe";
            return false;
        }
    }
    if (!replace_live(tmp, path, err))
        return false;
    if (g_write_probe && g_write_probe->on_committed)
        g_write_probe->on_committed(path);
    return true;
}

bool atomic_write_json(const std::filesystem::path& path, const nlohmann::json& doc, std::string& err)
{
    return atomic_write(path, doc.dump(2), err);
}

} // namespace media::fs
