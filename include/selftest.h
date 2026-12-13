// selftest.h - Automatic tests for the Feistel cipher (known answers,
// round trips and invalid-input handling).
#pragma once

namespace selftest {

// Runs every test, prints one line per test, returns the number of failures.
int runAll();

}  // namespace selftest
