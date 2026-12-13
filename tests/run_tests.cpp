// run_tests.cpp - Command-line test runner (exit code 0 = all tests passed).
#include "selftest.h"
#include "ui.h"

int main() {
    ui::initConsole();
    return selftest::runAll() == 0 ? 0 : 1;
}
