#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace media::fs {

/// Relative archive member: no absolute path, traversal, ADS, or reserved name.
[[nodiscard]] bool archive_entry_ok(std::string_view name, std::string& err);

/// Every member is safe, and names are unique ignoring ASCII case.
[[nodiscard]] bool validate_archive_entries(const std::vector<std::string>& entries, std::string& err);

/// Walk an extracted tree. Rejects reparse points, duplicate names, and extra NTFS streams.
[[nodiscard]] bool validate_extracted_tree(const std::filesystem::path& root, std::string& err);

[[nodiscard]] bool path_is_reparse(const std::filesystem::path& path);

/// List zip members. Windows uses System32 `tar.exe`, which reads deflate zips.
[[nodiscard]] bool list_zip_entries(const std::filesystem::path& zip, std::vector<std::string>& entries,
                                    std::string& err);

/// Validate members, extract into @p dest, then validate the extracted tree.
[[nodiscard]] bool extract_zip(const std::filesystem::path& zip, const std::filesystem::path& dest,
                               std::string& err);

} // namespace media::fs
