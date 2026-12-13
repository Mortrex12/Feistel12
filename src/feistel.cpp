// feistel.cpp - 16-bit, 4-round Feistel cipher implementation.
#include "feistel.h"

#include <bitset>
#include <cctype>
#include <random>

namespace feistel {

SubKeys keySchedule(std::uint16_t K1, std::uint16_t K2) {
    SubKeys k{};
    const std::uint16_t keys[2] = {K1, K2};
    for (int i = 0; i < 2; ++i) {           // K1 -> rounds 1,2   K2 -> rounds 3,4
        std::uint16_t reg = keys[i];
        for (int j = 0; j < 2; ++j) {
            k[i * 2 + j] = static_cast<std::uint8_t>(reg >> 8);  // top byte = round key
            reg = static_cast<std::uint16_t>(reg << 8);          // shift key by one byte
        }
    }
    return k;
}

std::uint8_t roundFunction(std::uint8_t right, std::uint8_t roundKey) {
    return static_cast<std::uint8_t>(right ^ roundKey);
}

// Core Feistel network. The same code encrypts and decrypts; only the
// order in which the round keys are used changes.
static std::uint16_t feistelNetwork(std::uint16_t block, const SubKeys& keys,
                                    std::vector<RoundTrace>* trace) {
    std::uint8_t L = static_cast<std::uint8_t>(block >> 8);
    std::uint8_t R = static_cast<std::uint8_t>(block & 0xFF);
    for (int r = 0; r < ROUNDS; ++r) {
        std::uint8_t f = roundFunction(R, keys[r]);
        std::uint8_t newL = R;
        std::uint8_t newR = static_cast<std::uint8_t>(L ^ f);
        if (trace) trace->push_back({r + 1, L, R, keys[r], f, newL, newR});
        L = newL;
        R = newR;
    }
    // Undo the swap of the last round: output = R4 | L4
    return static_cast<std::uint16_t>((R << 8) | L);
}

std::uint16_t encryptBlock(std::uint16_t block, std::uint16_t K1, std::uint16_t K2,
                           std::vector<RoundTrace>* trace) {
    return feistelNetwork(block, keySchedule(K1, K2), trace);
}

std::uint16_t decryptBlock(std::uint16_t block, std::uint16_t K1, std::uint16_t K2,
                           std::vector<RoundTrace>* trace) {
    SubKeys k = keySchedule(K1, K2);
    SubKeys reversed{k[3], k[2], k[1], k[0]};
    return feistelNetwork(block, reversed, trace);
}

std::string encryptText(const std::string& plain, std::uint16_t K1, std::uint16_t K2,
                        std::vector<BlockTrace>* traces, bool* padded) {
    std::string bytes = plain;
    bool pad = (bytes.size() % 2 != 0);
    if (pad) bytes += '\0';
    if (padded) *padded = pad;

    std::string out;
    for (std::size_t i = 0; i < bytes.size(); i += 2) {
        std::uint16_t block = static_cast<std::uint16_t>(
            (static_cast<unsigned char>(bytes[i]) << 8) | static_cast<unsigned char>(bytes[i + 1]));
        BlockTrace bt;
        bt.input = block;
        bt.output = encryptBlock(block, K1, K2, &bt.rounds);
        if (!out.empty()) out += ' ';
        out += hex16(bt.output);
        if (traces) traces->push_back(bt);
    }
    return out;
}

bool decryptText(const std::string& cipherHex, std::uint16_t K1, std::uint16_t K2,
                 std::string& plainOut, std::string& err, std::vector<BlockTrace>* traces) {
    plainOut.clear();
    std::string hex;
    for (char c : cipherHex) {
        unsigned char u = static_cast<unsigned char>(c);
        if (std::isspace(u)) continue;
        if (!std::isxdigit(u)) {
            err = "Ciphertext must be hexadecimal (0-9, A-F). Found '" + std::string(1, c) + "'.";
            return false;
        }
        hex += static_cast<char>(std::toupper(u));
    }
    if (hex.empty()) {
        err = "The ciphertext is empty.";
        return false;
    }
    if (hex.size() % 4 != 0) {
        err = "Ciphertext length must be a multiple of 4 hex digits (one 16-bit block = 4 digits).";
        return false;
    }
    for (std::size_t i = 0; i < hex.size(); i += 4) {
        std::uint16_t block = static_cast<std::uint16_t>(std::stoul(hex.substr(i, 4), nullptr, 16));
        BlockTrace bt;
        bt.input = block;
        bt.output = decryptBlock(block, K1, K2, &bt.rounds);
        plainOut += static_cast<char>(bt.output >> 8);
        plainOut += static_cast<char>(bt.output & 0xFF);
        if (traces) traces->push_back(bt);
    }
    if (!plainOut.empty() && plainOut.back() == '\0') plainOut.pop_back();  // remove padding
    err.clear();
    return true;
}

std::uint16_t randomKey() {
    static std::mt19937 gen{std::random_device{}()};
    std::uniform_int_distribution<int> dist(0, 0xFFFF);
    return static_cast<std::uint16_t>(dist(gen));
}

bool parseHex16(const std::string& text, std::uint16_t& out) {
    std::string s;
    for (char c : text)
        if (!std::isspace(static_cast<unsigned char>(c))) s += c;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s = s.substr(2);
    if (s.empty() || s.size() > 4) return false;
    for (char c : s)
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    out = static_cast<std::uint16_t>(std::stoul(s, nullptr, 16));
    return true;
}

std::string hex16(std::uint16_t v) {
    static const char* digits = "0123456789ABCDEF";
    std::string s(4, '0');
    for (int i = 3; i >= 0; --i) {
        s[i] = digits[v & 0xF];
        v = static_cast<std::uint16_t>(v >> 4);
    }
    return s;
}

std::string hex8(std::uint8_t v) { return hex16(v).substr(2); }
std::string bin8(std::uint8_t v) { return std::bitset<8>(v).to_string(); }
std::string bin16(std::uint16_t v) {
    std::string b = std::bitset<16>(v).to_string();
    return b.substr(0, 8) + " " + b.substr(8);
}

}  // namespace feistel
