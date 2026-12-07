#include "fs/disk_info.hpp"

#include "fs/path_sanitizer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#else
#include <fstream>
#include <sstream>
#include <sys/statvfs.h>
#if defined(__APPLE__)
#include <sys/mount.h>
#endif
#endif

namespace media::fs {
namespace {

std::string utf8_path(const std::filesystem::path& path)
{
    return media::path::path_to_generic_utf8(path);
}

std::string trim_copy(std::string text)
{
    auto blank = [](unsigned char c) { return std::isspace(c) != 0; };
    while (!text.empty() && blank(static_cast<unsigned char>(text.front())))
        text.erase(text.begin());
    while (!text.empty() && blank(static_cast<unsigned char>(text.back())))
        text.pop_back();
    text.erase(std::remove_if(text.begin(), text.end(),
                              [](unsigned char c) { return c < 0x20 || c == 0x7f; }),
               text.end());
    return text;
}

void finish_bytes(DiskBytes& bytes)
{
    if (!bytes.known)
        return;
    bytes.used = bytes.total >= bytes.free ? bytes.total - bytes.free : 0;
}

#if defined(_WIN32)

std::wstring wide_path(const std::filesystem::path& path)
{
    return path.wstring();
}

std::string wide_z(const wchar_t* text)
{
    if (!text || text[0] == L'\0')
        return {};
    const int chars = static_cast<int>(wcslen(text));
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, chars, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0)
        return {};
    std::string out(static_cast<std::size_t>(bytes), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, chars, out.data(), bytes, nullptr, nullptr);
    return out;
}

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE handle)
        : value(handle)
    {
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle()
    {
        if (value != INVALID_HANDLE_VALUE)
            CloseHandle(value);
    }
    explicit operator bool() const { return value != INVALID_HANDLE_VALUE; }
};

Handle open_zero(const std::wstring& name)
{
    return Handle(CreateFileW(name.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, 0, nullptr));
}

const char* kind_name(UINT kind)
{
    switch (kind) {
    case DRIVE_FIXED:
        return "fixed";
    case DRIVE_REMOVABLE:
        return "removable";
    case DRIVE_REMOTE:
        return "remote";
    case DRIVE_CDROM:
        return "cdrom";
    case DRIVE_RAMDISK:
        return "ram";
    default:
        return "unknown";
    }
}

void add_flag(std::vector<std::string>& flags, DWORD set, DWORD bit, const char* name)
{
    if ((set & bit) != 0)
        flags.emplace_back(name);
}

void volume_flags(DWORD set, std::vector<std::string>& flags)
{
    add_flag(flags, set, FILE_CASE_SENSITIVE_SEARCH, "case-sensitive");
    add_flag(flags, set, FILE_CASE_PRESERVED_NAMES, "case-preserved");
    add_flag(flags, set, FILE_UNICODE_ON_DISK, "unicode");
    add_flag(flags, set, FILE_PERSISTENT_ACLS, "acls");
    add_flag(flags, set, FILE_FILE_COMPRESSION, "compression");
    add_flag(flags, set, FILE_VOLUME_QUOTAS, "quotas");
    add_flag(flags, set, FILE_SUPPORTS_SPARSE_FILES, "sparse");
    add_flag(flags, set, FILE_SUPPORTS_REPARSE_POINTS, "reparse");
    add_flag(flags, set, FILE_SUPPORTS_ENCRYPTION, "encryption");
    add_flag(flags, set, FILE_NAMED_STREAMS, "named-streams");
    add_flag(flags, set, FILE_READ_ONLY_VOLUME, "read-only");
    add_flag(flags, set, FILE_SUPPORTS_HARD_LINKS, "hard-links");
    add_flag(flags, set, FILE_SUPPORTS_EXTENDED_ATTRIBUTES, "extended-attributes");
    add_flag(flags, set, FILE_SUPPORTS_OPEN_BY_FILE_ID, "open-by-id");
    add_flag(flags, set, FILE_SUPPORTS_USN_JOURNAL, "usn-journal");
    add_flag(flags, set, FILE_VOLUME_IS_COMPRESSED, "compressed");
    add_flag(flags, set, FILE_SUPPORTS_OBJECT_IDS, "object-ids");
#ifdef FILE_SUPPORTS_BLOCK_REFCOUNTING
    add_flag(flags, set, FILE_SUPPORTS_BLOCK_REFCOUNTING, "block-refcounting");
#endif
#ifdef FILE_SUPPORTS_POSIX_UNLINK_RENAME
    add_flag(flags, set, FILE_SUPPORTS_POSIX_UNLINK_RENAME, "posix-unlink");
#endif
}

std::string serial_text(DWORD serial)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04X-%04X", static_cast<unsigned>((serial >> 16) & 0xffff),
                  static_cast<unsigned>(serial & 0xffff));
    return buf;
}

const char* bus_name(unsigned bus)
{
    switch (bus) {
    case 1:
        return "SCSI";
    case 2:
        return "ATAPI";
    case 3:
        return "ATA";
    case 4:
        return "1394";
    case 5:
        return "SSA";
    case 6:
        return "Fibre";
    case 7:
        return "USB";
    case 8:
        return "RAID";
    case 9:
        return "iSCSI";
    case 10:
        return "SAS";
    case 11:
        return "SATA";
    case 12:
        return "SD";
    case 13:
        return "MMC";
    case 14:
        return "Virtual";
    case 15:
        return "File-backed virtual";
    case 16:
        return "Storage Spaces";
    case 17:
        return "NVMe";
    case 18:
        return "SCM";
    case 19:
        return "UFS";
    default:
        return "";
    }
}

std::string descriptor_string(const BYTE* buffer, DWORD bytes, DWORD offset)
{
    if (offset == 0 || offset >= bytes)
        return {};
    std::string out;
    for (DWORD i = offset; i < bytes && buffer[i] != 0; ++i) {
        const unsigned char c = buffer[i];
        if (c < 0x20 || c == 0x7f)
            continue;
        out.push_back(static_cast<char>(c));
    }
    return trim_copy(std::move(out));
}

std::string join_model(const std::string& vendor, const std::string& product)
{
    if (vendor.empty())
        return product;
    if (product.empty())
        return vendor;
    if (vendor == product)
        return product;
    return vendor + " " + product;
}

bool device_property(HANDLE handle, DiskInfo& info)
{
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    BYTE buffer[4096]{};
    DWORD got = 0;
    if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), buffer,
                         sizeof(buffer), &got, nullptr)
        || got < sizeof(STORAGE_DEVICE_DESCRIPTOR))
        return false;
    const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer);
    info.model = join_model(descriptor_string(buffer, got, desc->VendorIdOffset),
                            descriptor_string(buffer, got, desc->ProductIdOffset));
    info.firmware = descriptor_string(buffer, got, desc->ProductRevisionOffset);
    info.serial_number = descriptor_string(buffer, got, desc->SerialNumberOffset);
    info.bus = bus_name(desc->BusType);
    info.removable_media = desc->RemovableMedia != 0;
    if (desc->CommandQueueing)
        info.health.features.emplace_back("command-queue");
    if (info.bus == "NVMe")
        info.health.standard = "NVM Express";
    else if (info.bus == "SATA" || info.bus == "ATA" || info.bus == "ATAPI")
        info.health.standard = "ATA";
    else if (!info.bus.empty())
        info.health.standard = info.bus;
    return true;
}

void adapter_property(HANDLE handle, DiskInfo& info)
{
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageAdapterProperty;
    query.QueryType = PropertyStandardQuery;
    BYTE buffer[512]{};
    DWORD got = 0;
    if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), buffer,
                         sizeof(buffer), &got, nullptr)
        || got < sizeof(STORAGE_ADAPTER_DESCRIPTOR))
        return;
    const auto* desc = reinterpret_cast<const STORAGE_ADAPTER_DESCRIPTOR*>(buffer);
    if (desc->MaximumTransferLength > 0)
        info.health.max_transfer = std::to_string(desc->MaximumTransferLength);
    if (info.bus.empty())
        info.bus = bus_name(desc->BusType);
}

void seek_and_trim(HANDLE handle, DiskInfo& info)
{
    STORAGE_PROPERTY_QUERY seek{};
    seek.PropertyId = StorageDeviceSeekPenaltyProperty;
    seek.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR penalty{};
    DWORD got = 0;
    if (DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &seek, sizeof(seek), &penalty,
                        sizeof(penalty), &got, nullptr)
        && got >= sizeof(penalty))
        info.health.rotation = penalty.IncursSeekPenalty ? "hdd" : "ssd";

    STORAGE_PROPERTY_QUERY trim{};
    trim.PropertyId = StorageDeviceTrimProperty;
    trim.QueryType = PropertyStandardQuery;
    DEVICE_TRIM_DESCRIPTOR trimmed{};
    got = 0;
    if (DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &trim, sizeof(trim), &trimmed,
                        sizeof(trimmed), &got, nullptr)
        && got >= sizeof(trimmed) && trimmed.TrimEnabled)
        info.health.features.emplace_back("trim");
}

std::optional<std::uint64_t> le_counter(const BYTE* data, std::size_t bytes, std::size_t offset,
                                        std::uint64_t scale)
{
    if (offset + 16 > bytes)
        return std::nullopt;
    std::uint64_t low = 0;
    std::uint64_t high = 0;
    std::memcpy(&low, data + offset, 8);
    std::memcpy(&high, data + offset + 8, 8);
    if (high != 0)
        return std::nullopt;
    if (scale != 1 && low > (std::numeric_limits<std::uint64_t>::max)() / scale)
        return std::nullopt;
    return low * scale;
}

void nvme_health(HANDLE handle, DiskInfo& info)
{
    if (info.bus != "NVMe") {
        if (!info.bus.empty() && info.bus != "USB")
            info.health.note = "health counters were not read for this bus";
        return;
    }
    const DWORD data_bytes = 512;
    const DWORD extra = static_cast<DWORD>(sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) + data_bytes);
    std::vector<BYTE> query_buf(sizeof(STORAGE_PROPERTY_QUERY) + extra, 0);
    auto* query = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(query_buf.data());
    query->PropertyId = StorageDeviceProtocolSpecificProperty;
    query->QueryType = PropertyStandardQuery;
    auto* protocol = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(query->AdditionalParameters);
    protocol->ProtocolType = ProtocolTypeNvme;
    protocol->DataType = NVMeDataTypeLogPage;
    protocol->ProtocolDataRequestValue = 2;
    protocol->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    protocol->ProtocolDataLength = data_bytes;

    std::vector<BYTE> out(sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR) + data_bytes, 0);
    DWORD got = 0;
    if (!DeviceIoControl(handle, IOCTL_STORAGE_QUERY_PROPERTY, query_buf.data(),
                         static_cast<DWORD>(query_buf.size()), out.data(),
                         static_cast<DWORD>(out.size()), &got, nullptr)
        || got < sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR)) {
        info.health.note = "the device did not return a health log";
        return;
    }
    const auto* desc = reinterpret_cast<const STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(out.data());
    const auto* base = reinterpret_cast<const BYTE*>(&desc->ProtocolSpecificData);
    const auto* log = base + desc->ProtocolSpecificData.ProtocolDataOffset;
    if (log < out.data() || static_cast<std::size_t>(out.data() + got - log) < 144)
        return;
    const std::size_t log_bytes = static_cast<std::size_t>(out.data() + got - log);
    info.health.smart = true;
    const BYTE warning = log[0];
    if ((warning & 0x01) != 0)
        info.health.state = "critical";
    else if (warning != 0)
        info.health.state = "warning";
    else
        info.health.state = "good";
    const unsigned kelvin = static_cast<unsigned>(log[1]) | (static_cast<unsigned>(log[2]) << 8);
    if (kelvin > 273 && kelvin < 1000)
        info.health.temperature_c = static_cast<int>(kelvin - 273);
    if (log[5] <= 100)
        info.health.life_remaining_percent = 100 - static_cast<int>(log[5]);
    // A data unit is 512000 bytes (1000 sectors of 512).
    info.health.host_reads = le_counter(log, log_bytes, 32, 512000);
    info.health.host_writes = le_counter(log, log_bytes, 48, 512000);
    info.health.power_cycles = le_counter(log, log_bytes, 112, 1);
    info.health.power_on_hours = le_counter(log, log_bytes, 128, 1);
    if (info.health.rotation == "unknown")
        info.health.rotation = "ssd";
}

void physical_disk(const std::wstring& volume_root, DiskInfo& info)
{
    if (info.kind != "fixed" && info.kind != "removable")
        return;
    wchar_t volume_name[MAX_PATH]{};
    if (!GetVolumeNameForVolumeMountPointW(volume_root.c_str(), volume_name, MAX_PATH))
        return;
    std::wstring opened = volume_name;
    if (opened.rfind(L"\\\\?\\", 0) == 0)
        opened.replace(0, 4, L"\\\\.\\");
    while (!opened.empty() && (opened.back() == L'\\' || opened.back() == L'/'))
        opened.pop_back();

    Handle volume = open_zero(opened);
    if (!volume)
        return;
    VOLUME_DISK_EXTENTS extents{};
    DWORD got = 0;
    if (!DeviceIoControl(volume.value, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &extents,
                         sizeof(extents), &got, nullptr)
        || extents.NumberOfDiskExtents == 0)
        return;
    info.disk_number = static_cast<int>(extents.Extents[0].DiskNumber);
    const std::wstring disk = L"\\\\.\\PhysicalDrive" + std::to_wstring(extents.Extents[0].DiskNumber);
    Handle device = open_zero(disk);
    if (!device) {
        info.health.note = "the physical disk did not open";
        return;
    }
    if (!device_property(device.value, info))
        info.health.note = "the disk did not report its identity";
    adapter_property(device.value, info);
    seek_and_trim(device.value, info);
    nvme_health(device.value, info);
}

DiskInfo query_windows(const std::filesystem::path& asked)
{
    DiskInfo info;
    info.path = utf8_path(asked);
    const std::wstring full = wide_path(asked);
    wchar_t root_buf[MAX_PATH]{};
    if (!GetVolumePathNameW(full.c_str(), root_buf, MAX_PATH)) {
        info.error = "the volume for this folder was not found";
        return info;
    }
    info.root = utf8_path(std::filesystem::path(root_buf));
    const std::wstring root = root_buf;

    ULARGE_INTEGER free_avail{};
    ULARGE_INTEGER total{};
    ULARGE_INTEGER total_free{};
    if (!GetDiskFreeSpaceExW(root.c_str(), &free_avail, &total, &total_free)) {
        info.error = "the volume capacity was not readable";
        return info;
    }
    info.bytes.total = total.QuadPart;
    info.bytes.free = total_free.QuadPart;
    info.bytes.available = free_avail.QuadPart;
    info.bytes.known = true;
    finish_bytes(info.bytes);

    wchar_t label[MAX_PATH + 1]{};
    wchar_t fs_name[MAX_PATH + 1]{};
    DWORD serial = 0;
    DWORD max_component = 0;
    DWORD flags = 0;
    if (GetVolumeInformationW(root.c_str(), label, MAX_PATH, &serial, &max_component, &flags, fs_name,
                              MAX_PATH)) {
        info.label = trim_copy(wide_z(label));
        info.file_system = trim_copy(wide_z(fs_name));
        info.serial = serial_text(serial);
        info.max_component = max_component;
        volume_flags(flags, info.flags);
    }

    DWORD sectors_per_cluster = 0;
    DWORD bytes_per_sector = 0;
    DWORD free_clusters = 0;
    DWORD total_clusters = 0;
    if (GetDiskFreeSpaceW(root.c_str(), &sectors_per_cluster, &bytes_per_sector, &free_clusters,
                          &total_clusters)) {
        info.geometry.bytes_per_sector = bytes_per_sector;
        info.geometry.sectors_per_cluster = sectors_per_cluster;
        const std::uint64_t cluster =
            static_cast<std::uint64_t>(bytes_per_sector) * sectors_per_cluster;
        if (cluster <= 0xffffffffu)
            info.geometry.cluster_size = static_cast<std::uint32_t>(cluster);
    }

    info.kind = kind_name(GetDriveTypeW(root.c_str()));
    physical_disk(root, info);
    info.ok = true;
    return info;
}

#else

std::string filesystem_of(const std::string& path)
{
#if defined(__APPLE__)
    struct statfs st {};
    if (statfs(path.c_str(), &st) != 0)
        return {};
    return trim_copy(st.f_fstypename);
#else
    std::ifstream mounts("/proc/mounts");
    if (!mounts)
        return {};
    std::string best_point;
    std::string best_type;
    std::string line;
    while (std::getline(mounts, line)) {
        std::string device;
        std::string point;
        std::string type;
        std::istringstream row(line);
        if (!(row >> device >> point >> type))
            continue;
        if (path == point || (path.size() > point.size() && path.compare(0, point.size(), point) == 0
                              && (point == "/" || path[point.size()] == '/'))) {
            if (point.size() >= best_point.size()) {
                best_point = point;
                best_type = type;
            }
        }
    }
    return best_type;
#endif
}

DiskInfo query_posix(const std::filesystem::path& asked)
{
    DiskInfo info;
    info.path = utf8_path(asked);
    const std::string path = asked.string();
    struct statvfs st {};
    if (statvfs(path.c_str(), &st) != 0) {
        info.error = "the volume capacity was not readable";
        return info;
    }
    const std::uint64_t unit = st.f_frsize != 0 ? static_cast<std::uint64_t>(st.f_frsize)
                                                : static_cast<std::uint64_t>(st.f_bsize);
    info.bytes.total = static_cast<std::uint64_t>(st.f_blocks) * unit;
    info.bytes.free = static_cast<std::uint64_t>(st.f_bfree) * unit;
    info.bytes.available = static_cast<std::uint64_t>(st.f_bavail) * unit;
    info.bytes.known = true;
    finish_bytes(info.bytes);
    info.geometry.bytes_per_sector = static_cast<std::uint32_t>(st.f_bsize);
    info.file_system = filesystem_of(path);
    info.root = path;
    info.kind = "unknown";
    info.health.note = "this host reports the volume, not a physical disk";
    info.ok = true;
    return info;
}

#endif

} // namespace

DiskInfo disk_info(const std::filesystem::path& path)
{
    if (path.empty()) {
        DiskInfo info;
        info.error = "path is required";
        return info;
    }
    std::error_code ec;
    const std::filesystem::path absolute = std::filesystem::absolute(path, ec);
    if (ec) {
        DiskInfo info;
        info.path = utf8_path(path);
        info.error = "the path is not a volume";
        return info;
    }
#if defined(_WIN32)
    return query_windows(absolute);
#else
    return query_posix(absolute);
#endif
}

} // namespace media::fs
