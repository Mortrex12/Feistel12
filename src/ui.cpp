// ui.cpp - Console user-interface helpers.
#include "ui.h"

#include <cstdlib>
#include <iostream>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#    define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#  endif
#else
#  include <unistd.h>
#endif

namespace ui {

const char* const RESET   = "\x1b[0m";
const char* const BOLD    = "\x1b[1m";
const char* const DIM     = "\x1b[2m";
const char* const RED     = "\x1b[91m";
const char* const GREEN   = "\x1b[92m";
const char* const YELLOW  = "\x1b[93m";
const char* const BLUE    = "\x1b[94m";
const char* const MAGENTA = "\x1b[95m";
const char* const CYAN    = "\x1b[96m";

static bool g_color = false;  // true when the terminal understands ANSI colors

void initConsole() {
#ifdef _WIN32
    SetConsoleTitleA("CS320 Feistel Cipher");
    SetConsoleOutputCP(CP_UTF8);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (out != INVALID_HANDLE_VALUE && GetConsoleMode(out, &mode)) {
        g_color = SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
    }
#else
    g_color = isatty(STDOUT_FILENO);
#endif
}

void clearScreen() {
    if (g_color) {
        std::cout << "\x1b[2J\x1b[H";
    } else {
        std::cout << "\n";  // output is redirected: do not clear, just separate
    }
}

std::string paint(const std::string& text, const char* color) {
    if (!g_color) return text;
    return std::string(color) + text + RESET;
}

void line() {
    std::cout << paint("  ------------------------------------------------------------", DIM) << "\n";
}

void banner() {
    std::cout << paint("  ============================================================", CYAN) << "\n"
              << paint("        CS 320 : COMPUTER SECURITY  -  FEISTEL CIPHER", BOLD) << "\n"
              << paint("        King Faisal University - Dept. of Computer Science", DIM) << "\n"
              << paint("  ============================================================", CYAN) << "\n\n";
}

void section(const std::string& title) {
    std::cout << "\n" << paint("  == " + title + " ==", CYAN) << "\n\n";
}

void info(const std::string& msg)    { std::cout << paint("  [i] ", BLUE) << msg << "\n"; }
void success(const std::string& msg) { std::cout << paint("  [+] " + msg, GREEN) << "\n"; }
void warn(const std::string& msg)    { std::cout << paint("  [!] " + msg, YELLOW) << "\n"; }
void error(const std::string& msg)   { std::cout << paint("  [x] " + msg, RED) << "\n"; }

void result(const std::string& label, const std::string& value) {
    std::cout << "  " << paint(label + ": ", BOLD) << paint(value, GREEN) << "\n";
}

std::string trim(const std::string& s) {
    const char* ws = " \t\r\n";
    std::size_t start = s.find_first_not_of(ws);
    if (start == std::string::npos) return "";
    std::size_t end = s.find_last_not_of(ws);
    return s.substr(start, end - start + 1);
}

std::string readLine(const std::string& prompt) {
    std::cout << "  " << paint(prompt, YELLOW);
    std::cout.flush();
    std::string s;
    if (!std::getline(std::cin, s)) {  // end of input (Ctrl+Z / closed pipe)
        std::cout << "\n";
        std::exit(0);
    }
    if (!s.empty() && s.back() == '\r') s.pop_back();
    return s;
}

int readInt(const std::string& prompt, int minValue, int maxValue) {
    while (true) {
        std::string s = trim(readLine(prompt));
        try {
            std::size_t used = 0;
            long v = std::stol(s, &used);
            if (used == s.size() && v >= minValue && v <= maxValue) return static_cast<int>(v);
        } catch (...) {
            // fall through to the error message
        }
        error("Please enter a whole number between " + std::to_string(minValue) +
              " and " + std::to_string(maxValue) + ".");
    }
}

bool readYesNo(const std::string& prompt) {
    while (true) {
        std::string s = trim(readLine(prompt));
        if (s == "y" || s == "Y" || s == "yes" || s == "YES") return true;
        if (s == "n" || s == "N" || s == "no" || s == "NO") return false;
        error("Please answer y or n.");
    }
}

void pause() {
    std::cout << "\n";
    readLine("Press Enter to continue...");
}

}  // namespace ui
