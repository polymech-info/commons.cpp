#include "fs/glob_filter.hpp"

#include "fs/default_exclude.hpp"
#include "fs/file_extensions.hpp"
#include "fs/path_sanitizer.hpp"

namespace media::llm {

bool glob_exclude_default_path_component(std::string_view name_utf8) {
    return media::exclude::is_default_excluded(name_utf8);
}

bool glob_path_has_excluded_component(const std::filesystem::path& path) {
    for (const auto& part : path) {
        const std::string seg = media::path::path_to_utf8(part);
        if (seg.empty() || seg == "." || seg == "..") continue;
        if (glob_exclude_default_path_component(seg)) return true;
    }
    return false;
}

bool glob_file_extension_blocked_like_file_read(std::string_view ext_lower) {
    for (const char* b : pmui::k_llm_glob_blocked_exts) {
        if (ext_lower == b) return true;
    }
    return false;
}

} // namespace media::llm
