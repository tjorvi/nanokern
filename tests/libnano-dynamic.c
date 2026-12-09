// A shared library for tests/linux-dynamic.c: code, data, relocations, and
// thread-local storage in a second object.
static int calls;
__thread int per_thread = 40;

const char *greeting(void) { return "from the library"; }
int count(void) { return ++calls; }
int *thread_value(void) { return &per_thread; }
