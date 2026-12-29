/* awake.c - keeps chosen processors of a virtual machine from going to sleep while a command runs, for a benchmark with both ends on one machine, whose measured side would otherwise pay for waking the other one.
 *
 * A thread that sleeps on a virtual processor with nothing else to do lets that processor halt. Whoever wakes the thread then pays for a trip through the hypervisor, which has to put the halted processor back on a real one. Under WSL2 on a
 * Core i9-13900K a small request over HTTP/1.1 took a client on one core 16.8 us with .NET's handler and 20.0 with HttpAsm's while its server's eight threads slept between requests, and 9.7 and 7.0 with a server that never slept (2026-12-29):
 * what is paid differs between the two sides of a comparison, and here it turned one round. A peer on another machine costs the measured side nothing of the kind.
 *
 * One thread for each processor, in the scheduler's idle class (SCHED_IDLE): it runs only where nothing else wants to, gives way at once, and the kernel takes a processor that has nothing but it for an idle one when it looks for a place for
 * a thread that woke. It rests with PAUSE, which leaves the most to the core's other thread. To a program that asks how busy the machine is (quiet.sh) each counts as a busy processor: raise QUIET by as many.
 *
 * Not for every machine. A KVM host that polls for a while before it lets a halted processor go (kvm.halt_poll_ns, 200 us on the lab's) has no such cost, and its cores are few: the threads took the measured cores' second halves there, and a
 * request cost 1.7 to 2.5 times as much on either side of a comparison, which itself stayed as it was (2026-12-29). Measure a small request with these threads and without them before you use them: they are for a machine on which it gets cheaper.
 *
 * Usage: awake PROCESSORS COMMAND [ARGUMENT...]       PROCESSORS as taskset takes them, 4-13 or 8,10,12
 * Exit status: the command's, or 128 and the signal that ended it; 2 for a list that is none, and where a processor could not be kept awake: the command is ended then, for its figures would be those of sleeping processors.
 * Build: cc -O2 -pthread -o awake awake.c
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* rest: keeps one processor awake until the process ends. processor: its number, in the pointer's own bits. Ends the whole process with 2 where the kernel does not let a thread of the idle class onto it. */
static void *rest(void *processor) {
    int number = (int)(long)processor;
    cpu_set_t one;
    struct sched_param none = {0};
    CPU_ZERO(&one);
    CPU_SET(number, &one);
    if (pthread_setaffinity_np(pthread_self(), sizeof one, &one) != 0 || pthread_setschedparam(pthread_self(), SCHED_IDLE, &none) != 0) {
        fprintf(stderr, "awake: processor %d cannot be kept awake\n", number);
        _exit(2);
    }
    for (;;) __builtin_ia32_pause();
    return NULL;
}

/* listed: the processors that a list names. list: as taskset takes it, without a stride; into: gets them, at the most CPU_SETSIZE. Returns their number, 0 where the list is none. */
static int listed(const char *list, int *into) {
    int count = 0;
    while (*list != '\0') {
        char *end;
        long first = strtol(list, &end, 10), last = first;
        if (end == list || first < 0) return 0;
        if (*end == '-') {
            const char *from = end + 1;
            last = strtol(from, &end, 10);
            if (end == from) return 0;
        }
        if (last < first || last >= CPU_SETSIZE || (*end != '\0' && (*end != ',' || end[1] == '\0'))) return 0;
        for (long n = first; n <= last; n++) {
            if (count == CPU_SETSIZE) return 0;
            into[count++] = (int)n;
        }
        list = *end == ',' ? end + 1 : end;
    }
    return count;
}

/* main: the keeper's threads in a process of their own, which goes when this one does, however that ends, and the command beside it. */
int main(int argc, char **argv) {
    static int processors[CPU_SETSIZE];
    int count = argc < 3 ? 0 : listed(argv[1], processors);
    if (count == 0) {
        fprintf(stderr, "usage: awake PROCESSORS COMMAND [ARGUMENT...], PROCESSORS as taskset takes them: 4-13 or 8,10,12\n");
        return 2;
    }
    pid_t self = getpid(), keeper = fork();
    if (keeper < 0) { perror("awake"); return 2; }
    if (keeper == 0) {
        /* (the parent may have gone before the kernel was asked to tell) */
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != self) return 0;
        for (int i = 0; i < count; i++) {
            pthread_t thread;
            if (pthread_create(&thread, NULL, rest, (void *)(long)processors[i]) != 0) { perror("awake"); return 2; }
        }
        for (;;) pause();
    }
    pid_t command = fork();
    if (command == 0) {
        execvp(argv[2], argv + 2);
        perror(argv[2]);
        _exit(127);
    }
    int status = 0;
    pid_t ended = command < 0 ? -1 : waitpid(-1, &status, 0);
    if (ended != command) {
        /* the keeper went first, or there is no command: nothing that the command said would be worth anything */
        if (command > 0) { kill(command, SIGTERM); waitpid(command, NULL, 0); }
        kill(keeper, SIGKILL);
        waitpid(keeper, NULL, 0);
        return 2;
    }
    kill(keeper, SIGKILL);
    waitpid(keeper, NULL, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
