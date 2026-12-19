#include "evbulut/core/path_sanitizer.hpp"

#include <gtest/gtest.h>

#include <filesystem>

using namespace evbulut;

TEST(PathSanitizer, AcceptsSafeCrossPlatformPathsAndNormalizesSlashes) {
    auto r1 = sanitizeRelativePath("docs\\reports\\q4_2026.pdf");
    ASSERT_TRUE(r1);
    EXPECT_EQ(r1.value(), "docs/reports/q4_2026.pdf");

    auto r2 = sanitizeRelativePath("video.mkv");
    ASSERT_TRUE(r2);
    EXPECT_EQ(r2.value(), "video.mkv");
}

TEST(PathSanitizer, NormalizesMacOsNfdTurkishCharactersToNfc) {
    // "u" + U+0308 (diaeresis) + "c" + U+0327 (cedilla) + "s" + U+0327 (cedilla) + "g" + U+0306 (breve)
    const std::string nfd = "u\xCC\x88_c\xCC\xA7_s\xCC\xA7_g\xCC\x86.txt";
    const std::string nfc = "\xC3\xBC_\xC3\xA7_\xC5\x9F_\xC4\x9F.txt"; // ü_ç_ş_ğ.txt
    auto sanitized = sanitizeRelativePath(nfd);
    ASSERT_TRUE(sanitized);
    EXPECT_EQ(sanitized.value(), nfc);
}

TEST(PathSanitizer, RejectsTraversalAbsoluteAndIllegalNames) {
    EXPECT_FALSE(sanitizeRelativePath(""));
    EXPECT_FALSE(sanitizeRelativePath("../secret.txt"));
    EXPECT_FALSE(sanitizeRelativePath("dir/../../etc/passwd"));
    EXPECT_FALSE(sanitizeRelativePath("dir\\..\\evil.exe"));
    EXPECT_FALSE(sanitizeRelativePath("/etc/passwd"));
    EXPECT_FALSE(sanitizeRelativePath("\\Windows\\System32"));
    EXPECT_FALSE(sanitizeRelativePath("C:\\Users\\test.txt"));
    EXPECT_FALSE(sanitizeRelativePath("file:ads_stream.txt"));
    EXPECT_FALSE(sanitizeRelativePath("CON"));
    EXPECT_FALSE(sanitizeRelativePath("nul.txt"));
    EXPECT_FALSE(sanitizeRelativePath("folder/COM1.log"));
    EXPECT_FALSE(sanitizeRelativePath("bad*name?.txt"));
    EXPECT_FALSE(sanitizeRelativePath("trailing_space "));
    EXPECT_FALSE(sanitizeRelativePath("trailing_dot."));
    EXPECT_FALSE(sanitizeRelativePath("a//b.txt"));
    EXPECT_FALSE(sanitizeRelativePath("folder/"));
}

TEST(PathSanitizer, CaseFoldKeyDetectsCrossOsCollisions) {
    EXPECT_EQ(caseFoldKey("Report.PDF"), caseFoldKey("report.pdf"));
    const std::string nfd = "O\xCC\x88zel.txt";
    const std::string nfc = "\xC3\x96zel.txt";
    EXPECT_EQ(caseFoldKey(nfd), caseFoldKey(nfc));
}

TEST(PathSanitizer, RootContainmentPreventsSiblingPrefixTrick) {
    const auto tmpBase = std::filesystem::temp_directory_path() / "evbulut_test_root";
    std::error_code ec;
    std::filesystem::create_directories(tmpBase, ec);

    auto ok = resolveSafelyInsideRoot(tmpBase, "sub/file.bin");
    ASSERT_TRUE(ok);

    auto bad = resolveSafelyInsideRoot(tmpBase, "../evbulut_test_root_evil/pwn.bin");
    EXPECT_FALSE(bad);

    std::filesystem::remove_all(tmpBase, ec);
}
