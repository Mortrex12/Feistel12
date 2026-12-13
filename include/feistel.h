// feistel.h - A small Feistel cipher.
//
//   Block size : 16 bits  (Left half 8 bits | Right half 8 bits)
//   Key size   : 16 bits  - two keys K1 and K2, each one serves two rounds
//   Rounds     : 4
//   Round key  : the 16-bit key register is shifted by one byte each round;
//                the byte that comes out on top is the 8-bit round key
//                (round1 = high byte of K1, round2 = low byte of K1,
//                 round3 = high byte of K2, round4 = low byte of K2)
//   Round      : L(i) = R(i-1)
//                R(i) = L(i-1) XOR F(R(i-1), k(i)),   F(R, k) = R XOR k
//   Output     : halves swapped once more after round 4 (as in DES), so
//                decryption = the same algorithm with the round keys reversed.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace feistel {

constexpr int ROUNDS = 4;
using SubKeys = std::array<std::uint8_t, ROUNDS>;

struct RoundTrace {
    int round;
    std::uint8_t Lin, Rin;    // halves entering the round
    std::uint8_t key;         // 8-bit round key used
    std::uint8_t f;           // F(Rin, key)
    std::uint8_t Lout, Rout;  // halves leaving the round
};

struct BlockTrace {
    std::uint16_t input;
    std::uint16_t output;
    std::vector<RoundTrace> rounds;
};

SubKeys keySchedule(std::uint16_t K1, std::uint16_t K2);
std::uint8_t roundFunction(std::uint8_t right, std::uint8_t roundKey);

std::uint16_t encryptBlock(std::uint16_t block, std::uint16_t K1, std::uint16_t K2,
                           std::vector<RoundTrace>* trace = nullptr);
std::uint16_t decryptBlock(std::uint16_t block, std::uint16_t K1, std::uint16_t K2,
                           std::vector<RoundTrace>* trace = nullptr);

// Text mode: every 2 characters form one 16-bit block. An odd-length text is
// padded with one 0x00 byte. The ciphertext is written as hex: "77DD 1A2B ...".
std::string encryptText(const std::string& plain, std::uint16_t K1, std::uint16_t K2,
                        std::vector<BlockTrace>* traces = nullptr, bool* padded = nullptr);
bool decryptText(const std::string& cipherHex, std::uint16_t K1, std::uint16_t K2,
                 std::string& plainOut, std::string& err,
                 std::vector<BlockTrace>* traces = nullptr);

std::uint16_t randomKey();
bool parseHex16(const std::string& text, std::uint16_t& out);  // "1A2B", "0x1a2b"
std::string hex16(std::uint16_t v);
std::string hex8(std::uint8_t v);
std::string bin8(std::uint8_t v);
std::string bin16(std::uint16_t v);

}  // namespace feistel
