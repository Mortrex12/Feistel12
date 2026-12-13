// selftest.cpp - Test cases for the Feistel cipher covering normal,
// boundary and invalid inputs.
#include "selftest.h"

#include <iostream>
#include <string>

#include "feistel.h"
#include "ui.h"

namespace selftest {

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string& name) {
    if (ok) {
        ++g_pass;
        std::cout << ui::paint("  PASS  ", ui::GREEN) << name << "\n";
    } else {
        ++g_fail;
        std::cout << ui::paint("  FAIL  ", ui::RED) << name << "\n";
    }
}

int runAll() {
    using namespace feistel;
    g_pass = g_fail = 0;

    ui::section("Key schedule and round function");
    SubKeys k = keySchedule(0x1234, 0xABCD);
    check(k[0] == 0x12 && k[1] == 0x34 && k[2] == 0xAB && k[3] == 0xCD,
          "Key schedule: K1=1234, K2=ABCD -> round keys 12, 34, AB, CD");
    check(roundFunction(0x42, 0x12) == 0x50, "Round function: F(42, 12) = 42 XOR 12 = 50");

    ui::section("Known-answer tests");
    check(encryptBlock(0x4142, 0x1234, 0xABCD) == 0x77DD, "Block 4142 (\"AB\") -> 77DD");
    check(decryptBlock(0x77DD, 0x1234, 0xABCD) == 0x4142, "Block 77DD decrypts to 4142");
    check(encryptText("Hello, World!", 0x1234, 0xABCD) == "59FA 74F3 37B3 03C8 69ED 7CFB 559F",
          "\"Hello, World!\" -> 59FA 74F3 37B3 03C8 69ED 7CFB 559F");
    check(encryptBlock(0x4142, 0x1234, 0xABCD) != 0x4142, "Ciphertext differs from plaintext");

    ui::section("Round-trip tests (decrypt(encrypt(x)) = x)");
    bool allOk = true;
    const std::uint16_t keyPairs[4][2] = {{0x1234, 0xABCD}, {0x0000, 0x0000}, {0xFFFF, 0x0F0F},
                                          {randomKey(), randomKey()}};
    for (const auto& kp : keyPairs)
        for (std::uint32_t b = 0; b <= 0xFFFF; ++b) {
            std::uint16_t block = static_cast<std::uint16_t>(b);
            if (decryptBlock(encryptBlock(block, kp[0], kp[1]), kp[0], kp[1]) != block) allOk = false;
        }
    check(allOk, "All 65,536 possible blocks for 4 key pairs (incl. zero, all-ones and random keys)");

    std::string plain, err;
    std::string c = encryptText("Hello, World!", 0x1234, 0xABCD);
    check(decryptText(c, 0x1234, 0xABCD, plain, err) && plain == "Hello, World!",
          "Text with odd length (\"Hello, World!\", last block padded)");
    c = encryptText("CS320", 0xBEEF, 0x2026);
    check(decryptText(c, 0xBEEF, 0x2026, plain, err) && plain == "CS320", "Text \"CS320\"");
    c = encryptText("A", 0x0F0F, 0xF0F0);
    check(decryptText(c, 0x0F0F, 0xF0F0, plain, err) && plain == "A", "Single character \"A\"");
    check(decryptText("77dd", 0x1234, 0xABCD, plain, err) && plain == "AB", "Lowercase hex ciphertext \"77dd\"");

    ui::section("Wrong key and invalid input");
    decryptText(encryptText("SECRET", 0x1234, 0xABCD), 0x1235, 0xABCD, plain, err);
    check(plain != "SECRET", "Wrong key does not recover the plaintext");

    std::uint16_t v = 0;
    check(parseHex16("0x1A2B", v) && v == 0x1A2B, "Accepts key \"0x1A2B\"");
    check(parseHex16("ff", v) && v == 0x00FF, "Accepts short key \"ff\"");
    check(!parseHex16("12345", v), "Rejects key longer than 16 bits (\"12345\")");
    check(!parseHex16("ZZ", v), "Rejects non-hex key (\"ZZ\")");
    check(!parseHex16("", v), "Rejects empty key");
    check(!decryptText("77D", 0x1234, 0xABCD, plain, err), "Rejects ciphertext that is not whole blocks (\"77D\")");
    check(!decryptText("77DG", 0x1234, 0xABCD, plain, err), "Rejects non-hex ciphertext (\"77DG\")");
    check(!decryptText("   ", 0x1234, 0xABCD, plain, err), "Rejects empty ciphertext");

    std::cout << "\n";
    ui::line();
    std::string summary = std::to_string(g_pass) + " passed, " + std::to_string(g_fail) + " failed";
    if (g_fail == 0) ui::success("All tests passed: " + summary);
    else ui::error(summary);
    return g_fail;
}

}  // namespace selftest
