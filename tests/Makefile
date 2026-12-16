# Host tests for the updater's pure policy (no 3DS toolchain needed).
CXX      ?= c++
CXXFLAGS ?= -std=gnu++17 -O1 -g -Wall -Wextra -fno-exceptions -fno-rtti
SAN      ?= -fsanitize=address,undefined -fno-sanitize-recover=all

all: test_policy
	./test_policy fixtures

test_policy: test_policy.cpp ../src/updater_policy.h
	$(CXX) $(CXXFLAGS) $(SAN) -I../src -o $@ test_policy.cpp

clean:
	rm -f test_policy

.PHONY: all clean
