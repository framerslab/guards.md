// A second file with the header in it: the two must link together. And some headers redefine ordinary words, windows.h first of
// all, so guards.hpp must not use these. The words below are from windows.h, X11, Qt, Unreal Engine, Arduino and Apple's assert
// macros.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <iterator>
#include <locale>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define small char
#define hyper long
#define near
#define far
#define cdecl
#define pascal
#define interface struct
#define IN
#define OUT
#define OPTIONAL
#define CONST const
#define ERROR 0
#define DELETE 1
#define TEXT(x) x
#endif

#define None 0
#define Status int
#define Bool int
#define True 1
#define False 0
#define Always 2
#define Success 0
#define Above 0
#define Below 1

#define emit
#define slots
#define signals public
#define foreach for

#define check(x) ((void)(x))
#define checkf(x, ...) ((void)(x))
#define verify(x) ((void)(x))
#define ensure(x) (x)
#define require(x, label) if (!(x)) goto label
#define PI 3.1415926

#define bit(n) (1UL << (n))
#define word(...) makeWord(__VA_ARGS__)
#define sq(x) ((x) * (x))
#define constrain(x, low, high) (x)
#define HIGH 1
#define LOW 0
#define INPUT 0
#define OUTPUT 1
#define DEFAULT 1

#include <guards.hpp>

std::string redact_in_another_file(const std::string& text) { return guards::redact(text); }
