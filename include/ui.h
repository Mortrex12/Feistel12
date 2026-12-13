// ui.h - Console user-interface helpers (colors, menus, safe input).
#pragma once

#include <string>

namespace ui {

// ANSI color codes (only printed when the console supports them).
extern const char* const RESET;
extern const char* const BOLD;
extern const char* const DIM;
extern const char* const RED;
extern const char* const GREEN;
extern const char* const YELLOW;
extern const char* const BLUE;
extern const char* const MAGENTA;
extern const char* const CYAN;

void initConsole();                 // enable colors / set window title
void clearScreen();
std::string paint(const std::string& text, const char* color);

void banner();                      // big program title
void section(const std::string& title);
void line();                        // horizontal separator

void info(const std::string& msg);
void success(const std::string& msg);
void warn(const std::string& msg);
void error(const std::string& msg);
void result(const std::string& label, const std::string& value);

// Input helpers. All of them re-ask until the input is valid.
std::string readLine(const std::string& prompt);
int readInt(const std::string& prompt, int minValue, int maxValue);
bool readYesNo(const std::string& prompt);
void pause();

std::string trim(const std::string& s);

}  // namespace ui
