@echo off
REM Builds the cipher toolkit and the test runner with g++ (MinGW).
cd /d "%~dp0"
echo Building FeistelCipher.exe ...
g++ -std=c++17 -Wall -Wextra -O2 -static -Iinclude src\main.cpp src\feistel.cpp src\selftest.cpp src\ui.cpp -o FeistelCipher.exe || goto :fail
echo Building RunTests.exe ...
g++ -std=c++17 -Wall -Wextra -O2 -static -Iinclude tests\run_tests.cpp src\feistel.cpp src\selftest.cpp src\ui.cpp -o RunTests.exe || goto :fail
echo.
echo Done. Run FeistelCipher.exe to start the program, or RunTests.exe to run the tests.
exit /b 0
:fail
echo Build FAILED.
exit /b 1
