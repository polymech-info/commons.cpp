#pragma once

// The volume that contains a path: capacity, filesystem, and the physical
// disk behind it when the operating system will say. Health counters stay
// empty when the device does not answer; that does not fail the volume query.

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace media::fs {

struct DiskBytes {
    std::uint64_t total = 0;
    std::uint64_t free = 0;
    std::uint64_t available = 0;
    std::uint64_t used = 0;
    bool known = false;
};

struct DiskGeometry {
    std::uint32_t bytes_per_sector = 0;
    std::uint32_t sectors_per_cluster = 0;
    std::uint32_t cluster_size = 0;
};

/// Counters the device itself reports. `smart` is false when that log was
/// not readable. `state` is unknown, good, warning, or critical.
struct DiskHealth {
    bool smart = false;
    std::string state = "unknown";
    std::optional<int> temperature_c;
    std::optional<int> life_remaining_percent;
    std::optional<std::uint64_t> host_reads;
    std::optional<std::uint64_t> host_writes;
    std::optional<std::uint64_t> power_cycles;
    std::optional<std::uint64_t> power_on_hours;
    /// unknown, ssd, or hdd.
    std::string rotation = "unknown";
    std::optional<int> rpm;
    std::string current_transfer;
    std::string max_transfer;
    std::string standard;
    std::vector<std::string> features;
    std::string note;
};

struct DiskInfo {
    bool ok = false;
    std::string error;
    std::string path;
    /// Mount point of the volume that contains `path`.
    std::string root;
    std::string label;
    std::string file_system;
    /// fixed, removable, remote, cdrom, ram, or unknown.
    std::string kind = "unknown";
    /// Volume serial as XXXX-XXXX. Empty when the volume did not report one.
    std::string serial;
    std::uint32_t max_component = 0;
    std::vector<std::string> flags;
    DiskBytes bytes;
    DiskGeometry geometry;
    /// Physical disk index. -1 when this volume has no single local disk.
    int disk_number = -1;
    std::string model;
    std::string serial_number;
    std::string firmware;
    std::string bus;
    bool removable_media = false;
    DiskHealth health;
};

/// Volume and, when the device answers, physical-disk details for @p path.
/// A missing path or a volume that cannot be measured returns `ok == false`.
[[nodiscard]] DiskInfo disk_info(const std::filesystem::path& path);

} // namespace media::fs
