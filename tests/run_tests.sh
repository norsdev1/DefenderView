#!/bin/sh
# Core tests with g++ (Linux or MSYS2)
set -e
cd "$(dirname "$0")/.."
g++ -std=c++17 -g -O1 -Wall -Wextra $CXXFLAGS src/core/*.cpp tests/selftest.cpp -o tests/selftest
./tests/selftest
rm -f tests/selftest tests/selftest.exe
