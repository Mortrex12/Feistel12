// main.cpp - CS 320 Computer Security project: Feistel cipher.
//
//   Block size = 16 bits, Key size = 16 bits (two keys K1, K2),
//   Rounds = 4, Round function = shift by one byte and XOR.
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

#include "feistel.h"
#include "selftest.h"
#include "ui.h"

// Wraps text in quotes so leading/trailing spaces are visible.
static std::string inQuotes(const std::string& s) { return "\"" + s + "\""; }

// Replaces non-printable bytes with '.' (a wrong key gives random bytes).
static std::string printable(const std::string& s) {
    std::string out;
    for (char c : s) {
        unsigned char u = static_cast<unsigned char>(c);
        out += (u >= 32 && u < 127) ? c : '.';
    }
    return out;
}

static std::uint16_t readHex16(const std::string& prompt) {
    while (true) {
        std::uint16_t k = 0;
        if (feistel::parseHex16(ui::readLine(prompt), k)) return k;
        ui::error("Enter a 16-bit value as 1-4 hexadecimal digits, e.g. 1A2B or 0x1A2B.");
    }
}

static void readKeys(std::uint16_t& K1, std::uint16_t& K2, bool allowRandom) {
    bool random = allowRandom && ui::readYesNo("Generate the two 16-bit keys randomly? (y/n): ");
    if (random) {
        K1 = feistel::randomKey();
        do { K2 = feistel::randomKey(); } while (K2 == K1);
        ui::success("Random keys generated: K1 = " + feistel::hex16(K1) + ", K2 = " + feistel::hex16(K2));
        ui::warn("Write these keys down - they are needed for decryption!");
    } else {
        K1 = readHex16("Enter key K1 (16-bit hex, used in rounds 1-2): ");
        K2 = readHex16("Enter key K2 (16-bit hex, used in rounds 3-4): ");
    }
    feistel::SubKeys k = feistel::keySchedule(K1, K2);
    ui::info("Round keys (key shifted by one byte each round): k1=" + feistel::hex8(k[0]) + "  k2=" +
             feistel::hex8(k[1]) + "  k3=" + feistel::hex8(k[2]) + "  k4=" + feistel::hex8(k[3]));
}

static void printRounds(const std::vector<feistel::RoundTrace>& rounds) {
    std::cout << "    " << std::left << std::setw(7) << "Round" << std::setw(11) << "L in" << std::setw(11) << "R in"
              << std::setw(11) << "Key k" << std::setw(11) << "F=R^k" << std::setw(11) << "L out"
              << "R out=L^F" << std::right << "\n";
    for (const auto& r : rounds)
        std::cout << "    " << std::left << std::setw(7) << r.round << std::setw(11) << feistel::bin8(r.Lin)
                  << std::setw(11) << feistel::bin8(r.Rin) << std::setw(11) << feistel::bin8(r.key)
                  << std::setw(11) << feistel::bin8(r.f) << std::setw(11) << feistel::bin8(r.Lout)
                  << feistel::bin8(r.Rout) << std::right << "\n";
}

static void printBlockTraces(const std::vector<feistel::BlockTrace>& traces) {
    for (std::size_t i = 0; i < traces.size(); ++i) {
        const auto& t = traces[i];
        std::cout << "\n  " << ui::paint("Block " + std::to_string(i + 1), ui::BOLD) << ": input "
                  << feistel::hex16(t.input) << " (" << feistel::bin16(t.input) << ")\n";
        printRounds(t.rounds);
        std::cout << "    Output (halves swapped after round 4): " << ui::paint(feistel::hex16(t.output), ui::GREEN)
                  << " (" << feistel::bin16(t.output) << ")\n";
    }
}

static void encryptScreen() {
    ui::section("ENCRYPTION");
    std::string plain;
    while ((plain = ui::readLine("Enter plain text: ")).empty()) ui::error("The plain text is empty.");
    std::uint16_t K1, K2;
    readKeys(K1, K2, true);
    std::vector<feistel::BlockTrace> traces;
    bool padded = false;
    std::string cipher = feistel::encryptText(plain, K1, K2, &traces, &padded);
    std::cout << "\n";
    ui::result("Plain text       ", inQuotes(plain));
    ui::result("Encryption keys  ", "K1 = " + feistel::hex16(K1) + "   K2 = " + feistel::hex16(K2));
    ui::result("Cipher text (hex)", cipher);
    if (padded) ui::info("Odd length: one 0x00 byte was added to complete the last 16-bit block.");
    if (ui::readYesNo("Show all 4 rounds for every block? (y/n): ")) printBlockTraces(traces);
}

static void decryptScreen() {
    ui::section("DECRYPTION");
    std::string plain, err, cipher;
    while (true) {
        cipher = ui::readLine("Enter cipher text (hex, e.g. 77DD 1A2B): ");
        if (feistel::decryptText(cipher, 0, 0, plain, err)) break;  // validate the format first
        ui::error(err);
    }
    std::uint16_t K1 = 0, K2 = 0;
    readKeys(K1, K2, false);
    std::vector<feistel::BlockTrace> traces;
    feistel::decryptText(cipher, K1, K2, plain, err, &traces);
    std::cout << "\n";
    ui::result("Plain text", inQuotes(printable(plain)));
    ui::info("Decryption uses the same Feistel network with the round keys in reverse order (k4, k3, k2, k1).");
    if (ui::readYesNo("Show all 4 rounds for every block? (y/n): ")) printBlockTraces(traces);
}

static void blockDemoScreen() {
    ui::section("SINGLE 16-BIT BLOCK DEMO");
    std::uint16_t block = readHex16("Enter one 16-bit block (hex, e.g. 4142): ");
    std::uint16_t K1, K2;
    readKeys(K1, K2, true);

    std::vector<feistel::RoundTrace> enc, dec;
    std::uint16_t c = feistel::encryptBlock(block, K1, K2, &enc);
    std::uint16_t p = feistel::decryptBlock(c, K1, K2, &dec);

    std::cout << "\n  " << ui::paint("ENCRYPTION", ui::BOLD) << "   " << feistel::hex16(block) << " = "
              << feistel::bin16(block) << "\n";
    printRounds(enc);
    ui::result("Cipher block   ", feistel::hex16(c) + " = " + feistel::bin16(c));

    std::cout << "\n  " << ui::paint("DECRYPTION", ui::BOLD) << "   (round keys in reverse order)\n";
    printRounds(dec);
    ui::result("Recovered block", feistel::hex16(p) + " = " + feistel::bin16(p));
    if (p == block) ui::success("Decryption recovered the original block.");
}

static void aboutScreen() {
    ui::section("HOW THE FEISTEL CIPHER WORKS");
    std::cout <<
        "  Specification: block = 16 bits, key = 16 bits (two keys K1, K2), 4 rounds,\n"
        "  round function = shift by one byte and XOR.\n\n"
        "  - The 16-bit block is split into two 8-bit halves: L0 | R0.\n"
        "  - Key schedule: K1 is used for rounds 1-2 and K2 for rounds 3-4. In each round the\n"
        "    16-bit key register is SHIFTED BY ONE BYTE; the byte on top is the round key:\n"
        "        k1 = high byte of K1, k2 = low byte of K1, k3 = high byte of K2, k4 = low byte of K2\n"
        "  - Each round i (i = 1..4):\n"
        "        L(i) = R(i-1)\n"
        "        R(i) = L(i-1) XOR F(R(i-1), k(i))      where  F(R, k) = R XOR k\n"
        "  - After round 4 the two halves are swapped back: cipher text = R4 | L4.\n"
        "  - Decryption runs exactly the same network with the round keys reversed\n"
        "    (k4, k3, k2, k1). This is the main advantage of the Feistel structure: F does\n"
        "    not need to be invertible.\n"
        "  - Text is encrypted 2 characters (16 bits) at a time; the result is shown in hex.\n";
}

int main() {
    ui::initConsole();
    while (true) {
        ui::clearScreen();
        ui::banner();
        std::cout << ui::paint("  FEISTEL CIPHER   Block 16 bits | Key 16 bits x 2 | 4 rounds", ui::BOLD) << "\n\n";
        const char* items[] = {"Encrypt   (plain text + encryption key  -> cipher text)",
                               "Decrypt   (cipher text + decryption key -> plain text)",
                               "Single 16-bit block demo (shows every round in binary)",
                               "How it works",
                               "Run self-tests"};
        for (int i = 0; i < 5; ++i)
            std::cout << "    " << ui::paint(std::to_string(i + 1) + ".", ui::CYAN) << " " << items[i] << "\n";
        std::cout << "    " << ui::paint("0.", ui::CYAN) << " Exit\n\n";

        switch (ui::readInt("Choose an option: ", 0, 5)) {
            case 0:
                std::cout << "\n";
                ui::success("Goodbye!");
                return 0;
            case 1: encryptScreen(); break;
            case 2: decryptScreen(); break;
            case 3: blockDemoScreen(); break;
            case 4: aboutScreen(); break;
            case 5: selftest::runAll(); break;
        }
        ui::pause();
    }
}
