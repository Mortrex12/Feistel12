# CS 320 Computer Security — Feistel Cipher (C++)

A menu-driven C++17 console program for programming project #3 in the Fall 2026
guidelines. It implements a Feistel cipher, both encryption and decryption, with:

* **Block size:** 16 bits
* **Key size:** 16 bits. Two keys, K1 and K2, are generated randomly or typed in.
* **Rounds:** 4
* **Round function:** shift by one byte and XOR

To encrypt, the program asks for the **plain text** and the **encryption key** and shows the
**cipher text**. To decrypt, it asks for the **cipher text** and the **decryption key** and shows
the **plain text**. It can also print all 4 rounds in binary, which helps when you demonstrate
and explain the code.

## Quick start
1. Run `build.bat`. It creates `FeistelCipher.exe` and `RunTests.exe`.
2. Run `FeistelCipher.exe`. The menu has options to encrypt, decrypt, show a single block
   round by round, explain the algorithm, and run the self-tests.
3. `RunTests.exe` runs all the tests. The same tests can be run from inside the program
   (option 5).

The program is built with `-static`, so the .exe runs on any Windows PC without installing
anything.

## Build & run

```
build.bat            REM builds FeistelCipher.exe and RunTests.exe
FeistelCipher.exe    REM the program
RunTests.exe         REM automated tests (exit code 0 = all passed)
```

Manual build (any C++17 compiler, e.g. g++ or Visual Studio):

```
g++ -std=c++17 -Iinclude src/*.cpp -o FeistelCipher.exe
```

## Project structure

```
include/  feistel.h  ui.h  selftest.h
src/      feistel.cpp  ui.cpp  selftest.cpp  main.cpp
tests/    run_tests.cpp
```

| File | Purpose |
|------|---------|
| `feistel.cpp` | The algorithm: key schedule, round function, Feistel network, text and hex conversion |
| `main.cpp` | Menus and screens (the user interface) |
| `ui.cpp` | Console colors and safe input. Invalid input is re-asked. |
| `selftest.cpp` | Automatic tests |

## Algorithm

1. Split the 16-bit block into two 8-bit halves: `L0 | R0`.
2. **Key schedule (shift by one byte).** K1 is used for rounds 1–2 and K2 for rounds 3–4.
   In each round the 16-bit key register is shifted by one byte, and the top byte becomes
   the round key:
   `k1 = K1[high]`, `k2 = K1[low]`, `k3 = K2[high]`, `k4 = K2[low]`.
3. **Each round** (i = 1..4):
   * `L(i) = R(i−1)`
   * `R(i) = L(i−1) XOR F(R(i−1), k(i))`, where `F(R, k) = R XOR k`
4. After round 4 the halves are swapped back, so the cipher text is `R4 | L4`.
5. **Decryption** runs the same network with the round keys reversed (`k4, k3, k2, k1`).
6. **Text mode** takes 2 characters per block. Odd-length text is padded with one 0x00
   byte, and the cipher text is shown in hex.

If your instructor means a different round function, change only
`feistel::roundFunction()` in `src/feistel.cpp`.

### Worked example (block `4142` = "AB", K1 = `1234`, K2 = `ABCD`)

| Round | Key | L in | R in | F = R ⊕ k | L out | R out = L ⊕ F |
|------:|----:|-----:|-----:|----------:|------:|--------------:|
| 1 | 12 | 41 | 42 | 50 | 42 | 11 |
| 2 | 34 | 42 | 11 | 25 | 11 | 67 |
| 3 | AB | 11 | 67 | CC | 67 | DD |
| 4 | CD | 67 | DD | 10 | DD | 77 |

Cipher text = R4 | L4 = **77DD**.

## Test cases (useful for the report's "Testing" section)

| Input | Keys | Expected result |
|-------|------|-----------------|
| block `4142` ("AB") | K1=1234, K2=ABCD | `77DD` |
| `Hello, World!` (odd length) | K1=1234, K2=ABCD | `59FA 74F3 37B3 03C8 69ED 7CFB 559F` |
| all 65,536 blocks | 4 key pairs (zero, all-ones, random…) | decrypt(encrypt(x)) = x |
| cipher `77dd` (lowercase) | K1=1234, K2=ABCD | `AB` |
| decrypt with the wrong key `1235` | — | the plain text is NOT recovered |
| key `12345` / `ZZ` / empty | — | rejected, user asked again |
| cipher `77D` / `77DG` / empty | — | rejected, user asked again |

## References
1. W. Stallings and L. Brown, *Computer Security: Principles and Practice*, 2nd ed., Pearson.
2. W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed., Pearson, 2020, Ch. 4 (Block ciphers and the Feistel cipher structure).
3. H. Feistel, "Cryptography and Computer Privacy," *Scientific American*, vol. 228, no. 5, pp. 15–23, 1973.
