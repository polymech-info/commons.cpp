#include "fs/archive.hpp"

#include "fs/path_sanitizer.hpp"
#include "process/process_helpers.hpp"
#include "string/string_utils.hpp"

#include <filesystem>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#endif

namespace media::fs {
namespace {

namespace fs = std::filesystem;

std::string slash_normalize(std::string_view name)
{
    std::string text(name);
    for (char& c : text) {
        if (c == '\\')
            c = '/';
    }
    return text;
}

std::string case_key(std::string_view name)
{
    std::string key = slash_normalize(name);
    key = media::strutil::lower_ascii(std::move(key));
    while (!key.empty() && key.back() == '/')
        key.pop_back();
    return key;
}

bool file_has_extra_streams(const fs::path& path)
{
#if defined(_WIN32)
    WIN32_FIND_STREAM_DATA data{};
    const HANDLE find = ::FindFirstStreamW(path.wstring().c_str(), FindStreamInfoStandard, &data, 0);
    if (find == INVALID_HANDLE_VALUE)
        return false;
    bool extra = false;
    do {
        if (std::wstring(data.cStreamName) != L"::$DATA") {
            extra = true;
            break;
        }
    } while (::FindNextStreamW(find, &data));
    ::FindClose(find);
    return extra;
#else
    (void)path;
    return false;
#endif
}

#if defined(_WIN32)
fs::path system_tar()
{
    wchar_t sys[MAX_PATH]{};
    const UINT n = ::GetSystemDirectoryW(sys, MAX_PATH);
    return (n > 0 && n < MAX_PATH) ? fs::path(sys) / L"tar.exe" : fs::path(L"tar.exe");
}

bool run_tar(const std::wstring& args, std::string* captured, DWORD& code, std::string& err)
{
    const fs::path tar = system_tar();
    std::wstring cmd = media::process::quote_process_arg(tar.wstring()) + L" " + args;
    std::vector<wchar_t> mutable_cmd(cmd.begin(), cmd.end());
    mutable_cmd.push_back(L'\0');

    HANDLE out_read = nullptr;
    HANDLE out_write = nullptr;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    if (captured) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        if (!::CreatePipe(&out_read, &out_write, &sa, 0)) {
            err = "could not capture tar.exe output";
            return false;
        }
        ::SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = out_write;
        si.hStdError = out_write;
        si.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
    }

    PROCESS_INFORMATION pi{};
    const BOOL started = ::CreateProcessW(tar.wstring().c_str(), mutable_cmd.data(), nullptr, nullptr,
                                          captured != nullptr, CREATE_NO_WINDOW, nullptr, nullptr, &si,
                                          &pi);
    if (out_write)
        ::CloseHandle(out_write);
    if (!started) {
        if (out_read)
            ::CloseHandle(out_read);
        err = "could not start tar.exe";
        return false;
    }
    if (captured) {
        captured->clear();
        char buf[4096];
        DWORD got = 0;
        while (::ReadFile(out_read, buf, sizeof(buf), &got, nullptr) && got > 0)
            captured->append(buf, buf + got);
        ::CloseHandle(out_read);
    }
    ::WaitForSingleObject(pi.hProcess, INFINITE);
    code = 1;
    ::GetExitCodeProcess(pi.hProcess, &code);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return true;
}
#endif

} // namespace

bool path_is_reparse(const fs::path& path)
{
#if defined(_WIN32)
    const DWORD attr = ::GetFileAttributesW(path.wstring().c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    std::error_code ec;
    return fs::is_symlink(path, ec);
#endif
}

bool archive_entry_ok(std::string_view name, std::string& err)
{
    if (name.empty()) {
        err = "archive entry is empty";
        return false;
    }
    const std::string text = slash_normalize(name);
    if (text.starts_with('/') || text.starts_with("//")
        || (text.size() >= 2 && ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z'))
            && text[1] == ':')) {
        err = "archive entry is absolute: " + std::string(name);
        return false;
    }
    if (text.find(':') != std::string::npos) {
        err = "archive entry has an alternate data stream: " + std::string(name);
        return false;
    }
    std::stringstream parts(text);
    std::string part;
    while (std::getline(parts, part, '/')) {
        if (part.empty() || part == ".")
            continue;
        if (part == "..") {
            err = "archive entry escapes the extract root: " + std::string(name);
            return false;
        }
        if (!media::path::is_safe_path_component(part)) {
            err = "archive entry is not a safe name: " + std::string(name);
            return false;
        }
    }
    return true;
}

bool validate_archive_entries(const std::vector<std::string>& entries, std::string& err)
{
    std::unordered_set<std::string> seen;
    for (const auto& entry : entries) {
        if (!archive_entry_ok(entry, err))
            return false;
        if (!seen.insert(case_key(entry)).second) {
            err = "archive has a duplicate entry: " + entry;
            return false;
        }
    }
    return true;
}

bool validate_extracted_tree(const fs::path& root, std::string& err)
{
    std::error_code ec;
    if (!fs::exists(root, ec)) {
        err = "extracted tree is missing: " + media::path::path_to_utf8(root);
        return false;
    }
    std::unordered_set<std::string> seen;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
         !ec && it != end; it.increment(ec)) {
        const fs::path path = it->path();
        if (path_is_reparse(path) || it->is_symlink(ec)) {
            err = "extracted tree contains a reparse point: " + media::path::path_to_utf8(path);
            return false;
        }
        const fs::path rel = path.lexically_relative(root);
        const std::string rel_u8 = media::path::path_to_utf8(rel);
        if (!archive_entry_ok(rel_u8, err))
            return false;
        if (!seen.insert(case_key(rel_u8)).second) {
            err = "extracted tree has a duplicate path: " + rel_u8;
            return false;
        }
        if (it->is_regular_file(ec) && file_has_extra_streams(path)) {
            err = "extracted file has an alternate data stream: " + media::path::path_to_utf8(path);
            return false;
        }
    }
    if (ec) {
        err = "could not walk the extracted tree: " + ec.message();
        return false;
    }
    return true;
}

bool list_zip_entries(const fs::path& zip, std::vector<std::string>& entries, std::string& err)
{
    entries.clear();
#if !defined(_WIN32)
    (void)zip;
    err = "zip listing is only available on Windows";
    return false;
#else
    std::string text;
    DWORD code = 1;
    const std::wstring args = L"-tf " + media::process::quote_process_arg(zip.wstring());
    if (!run_tar(args, &text, code, err))
        return false;
    if (code != 0) {
        err = "tar.exe list failed with exit " + std::to_string(code);
        return false;
    }
    std::stringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (!line.empty())
            entries.push_back(line);
    }
    return true;
#endif
}

bool extract_zip(const fs::path& zip, const fs::path& dest, std::string& err)
{
    std::vector<std::string> entries;
    if (!list_zip_entries(zip, entries, err) || !validate_archive_entries(entries, err))
        return false;
#if !defined(_WIN32)
    (void)dest;
    err = "zip extract is only available on Windows";
    return false;
#else
    std::error_code ec;
    fs::remove_all(dest, ec);
    fs::create_directories(dest, ec);
    DWORD code = 1;
    const std::wstring args = L"-xf " + media::process::quote_process_arg(zip.wstring()) + L" -C "
        + media::process::quote_process_arg(dest.wstring());
    if (!run_tar(args, nullptr, code, err))
        return false;
    if (code != 0) {
        err = "tar.exe extract failed with exit " + std::to_string(code);
        return false;
    }
    return validate_extracted_tree(dest, err);
#endif
}

} // namespace media::fs
