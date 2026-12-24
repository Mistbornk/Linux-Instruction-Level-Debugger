/* Built twice: a library whose constructor raises, and a program using it. */
#include <signal.h>
#include <stdio.h>
#ifdef LIBRARY
static volatile sig_atomic_t handled;
static void handler(int signal) { handled = signal; }
__attribute__((constructor)) static void start(void) {
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
}
int constructed(void) { return handled; }
#else
int constructed(void);
int main(void) {
    printf("CONSTRUCTED=%d\n", constructed());
    return 0;
}
#endif
