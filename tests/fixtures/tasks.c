/* Targets that create other tasks or change shared debugger state. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CODE ((void *)0x10000000)

__attribute__((noinline)) int work(void) { return 7; }
#if CASE == 3
static void *thread(void *unused) {
    work();
    return unused;
}
#endif

int main(void) {
    int status = 0;
    (void)status;
    setvbuf(stdout, NULL, _IONBF, 0);
#if CASE == 7 /* stdout is shared too; fill the pipe, then stop. */
    char block[4096];
    memset(block, 'x', sizeof(block));
    signal(SIGUSR1, SIG_IGN);
    fcntl(STDOUT_FILENO, F_SETFL, fcntl(STDOUT_FILENO, F_GETFL) | O_NONBLOCK);
    while (write(STDOUT_FILENO, block, sizeof(block)) > 0)
        ;
    raise(SIGUSR1);
#elif CASE == 1 /* fork: the child inherits a copy of every INT3. */
    pid_t child = fork();
    if (child == 0)
        _exit(work());
    waitpid(child, &status, 0);
    printf("CHILD signal=%d exit=%d\n", WTERMSIG(status), WEXITSTATUS(status));
    printf("PARENT work=%d\n", work());
#elif CASE == 2 /* vfork: the child runs in the parent's address space. */
    pid_t child = vfork();
    if (child == 0)
        _exit(work());
    waitpid(child, &status, 0);
    printf("CHILD signal=%d exit=%d\n", WTERMSIG(status), WEXITSTATUS(status));
    printf("PARENT work=%d\n", work());
#elif CASE == 3
    pthread_t id;
    if (pthread_create(&id, NULL, thread, NULL))
        return 2;
    pthread_join(id, NULL);
    puts("JOINED");
#elif CASE == 4 /* stdin is shared with the debugger. */
    fcntl(STDIN_FILENO, F_SETFL, fcntl(STDIN_FILENO, F_GETFL) | O_NONBLOCK);
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    puts("NONBLOCK");
#elif CASE == 5 || CASE == 6 /* shared r-x, then private r-x that is unmapped */
    const unsigned char code[] = {0x90, 0xc3};
    int fd = memfd_create("code", 0);
    if (fd < 0 || write(fd, code, sizeof(code)) != sizeof(code) || ftruncate(fd, 4096))
        return 2;
    if (mmap(CODE, 4096, PROT_READ | PROT_EXEC,
             (CASE == 5 ? MAP_SHARED : MAP_PRIVATE) | MAP_FIXED, fd, 0) == MAP_FAILED)
        return 3;
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    ((void (*)(void))CODE)();
    munmap(CODE, 4096);
    raise(SIGUSR1);
    puts("MAPPED");
#endif
    return 0;
}
