// Static musl program linked at its toolchain's default address, outside
// the native app window. Formats with snprintf and writes the result.
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char buf[128];
    int n = snprintf(buf, sizeof buf, "snprintf %d %s %#x %.3f\n", 42, "nano", 255, 3.14159);
    return n > 0 && write(1, buf, n) == n ? 0 : 1;
}
