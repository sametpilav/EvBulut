#include "evbulut/core/platform_fs.hpp"

#if defined(_WIN32)
    #include <windows.h>
#elif defined(__APPLE__)
    #include <fcntl.h>
    #include <unistd.h>
#elif defined(__linux__)
    #include <fcntl.h>
    #include <unistd.h>
#endif

namespace evbulut::platform_fs {

const char* currentPlatformName() noexcept {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

Result<void> syncFileDurable(const std::filesystem::path& filePath) {
#if defined(_WIN32)
    const HANDLE handle = CreateFileW(
        filePath.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "CreateFileW failed for durable sync");
    }
    const BOOL ok = FlushFileBuffers(handle);
    CloseHandle(handle);
    if (!ok) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileSyncFailed,
                           "FlushFileBuffers failed");
    }
    return Result<void>::ok();
#elif defined(__APPLE__)
    const int fd = ::open(filePath.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "open failed for F_FULLFSYNC");
    }
    int rc = ::fcntl(fd, F_FULLFSYNC);
    if (rc != 0) {
        // Some virtual/network filesystems reject F_FULLFSYNC; fall back to fsync
        rc = ::fsync(fd);
    }
    ::close(fd);
    if (rc != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileSyncFailed,
                           "F_FULLFSYNC/fsync failed on macOS");
    }
    return Result<void>::ok();
#elif defined(__linux__)
    const int fd = ::open(filePath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "open failed for fdatasync");
    }
    const int rc = ::fdatasync(fd);
    ::close(fd);
    if (rc != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileSyncFailed,
                           "fdatasync failed on Linux");
    }
    return Result<void>::ok();
#else
    (void)filePath;
    return Result<void>::ok();
#endif
}

Result<void> syncParentDirectory(const std::filesystem::path& path) {
#if defined(_WIN32)
    (void)path;
    return Result<void>::ok();
#elif defined(__APPLE__) || defined(__linux__)
    const std::filesystem::path parent = path.has_parent_path() ? path.parent_path() : std::filesystem::path(".");
    int flags = O_RDONLY;
    #if defined(O_DIRECTORY)
        flags |= O_DIRECTORY;
    #endif
    #if defined(O_CLOEXEC)
        flags |= O_CLOEXEC;
    #endif
    const int fd = ::open(parent.c_str(), flags);
    if (fd < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "Failed to open parent directory for fsync");
    }
    const int rc = ::fsync(fd);
    ::close(fd);
    if (rc != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileSyncFailed,
                           "Parent directory fsync failed");
    }
    return Result<void>::ok();
#else
    (void)path;
    return Result<void>::ok();
#endif
}

Result<void> atomicReplaceFile(const std::filesystem::path& sourcePath,
                               const std::filesystem::path& destinationPath) {
    auto syncRes = syncFileDurable(sourcePath);
    if (!syncRes) {
        return syncRes;
    }

#if defined(_WIN32)
    if (!MoveFileExW(sourcePath.c_str(),
                     destinationPath.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileRenameFailed,
                           "MoveFileExW atomic replace failed");
    }
    return Result<void>::ok();
#elif defined(__APPLE__) || defined(__linux__)
    if (::rename(sourcePath.c_str(), destinationPath.c_str()) != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileRenameFailed,
                           "POSIX atomic rename failed");
    }
    return syncParentDirectory(destinationPath);
#else
    std::error_code ec;
    std::filesystem::rename(sourcePath, destinationPath, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileRenameFailed, ec.message());
    }
    return Result<void>::ok();
#endif
}

Result<void> preallocateFile(const std::filesystem::path& filePath,
                             std::uint64_t targetSizeBytes) {
    if (targetSizeBytes == 0) {
        return Result<void>::ok();
    }
#if defined(_WIN32)
    const HANDLE handle = CreateFileW(
        filePath.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "CreateFileW failed for preallocation");
    }
    LARGE_INTEGER sizeLi{};
    sizeLi.QuadPart = static_cast<LONGLONG>(targetSizeBytes);
    FILE_ALLOCATION_INFO allocInfo{};
    allocInfo.AllocationSize = sizeLi;
    const BOOL allocOk = SetFileInformationByHandle(handle, FileAllocationInfo, &allocInfo, sizeof(allocInfo));
    BOOL eofOk = TRUE;
    if (allocOk) {
        eofOk = SetFilePointerEx(handle, sizeLi, nullptr, FILE_BEGIN) && SetEndOfFile(handle);
    }
    CloseHandle(handle);
    if (!allocOk || !eofOk) {
        return Error::make(ErrorCategory::Io, ErrorCode::PreallocateFailed,
                           "Windows file preallocation failed");
    }
    return Result<void>::ok();
#elif defined(__APPLE__)
    const int fd = ::open(filePath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "open failed for F_PREALLOCATE");
    }
    fstore_t store{};
    store.fst_flags = F_ALLOCATECONTIG;
    store.fst_posmode = F_PEOFPOSMODE;
    store.fst_offset = 0;
    store.fst_length = static_cast<off_t>(targetSizeBytes);
    if (::fcntl(fd, F_PREALLOCATE, &store) == -1) {
        store.fst_flags = F_ALLOCATEALL;
        ::fcntl(fd, F_PREALLOCATE, &store); // Best effort; fall back to ftruncate
    }
    const int rc = ::ftruncate(fd, static_cast<off_t>(targetSizeBytes));
    ::close(fd);
    if (rc != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::PreallocateFailed,
                           "ftruncate failed during macOS preallocation");
    }
    return Result<void>::ok();
#elif defined(__linux__)
    const int fd = ::open(filePath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "open failed for posix_fallocate");
    }
    const int rc = ::posix_fallocate(fd, 0, static_cast<off_t>(targetSizeBytes));
    ::close(fd);
    if (rc != 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::PreallocateFailed,
                           "posix_fallocate failed on Linux");
    }
    return Result<void>::ok();
#else
    (void)filePath;
    (void)targetSizeBytes;
    return Result<void>::ok();
#endif
}

} // namespace evbulut::platform_fs
