/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* POSIX threads on top of clone(CLONE_VM|CLONE_THREAD|...) and futex.
 *
 * Built twice: dynamically (t_thread, everything) and with -static -pthread
 * -DTHREAD_STATIC (t_thread_static, a subset: static binaries set up TLS and the
 * thread descriptor on a different path).
 *
 * Single CPU, 100 Hz round-robin: nothing here spin-waits; every wait blocks in
 * the kernel (futex, read, nanosleep) or yields. */
#define _GNU_SOURCE
#include "test.h"
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>

#ifdef THREAD_STATIC
#define NAME "t_thread_static"
#define FULL 0
#else
#define NAME "t_thread"
#define FULL 1
#endif

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* --- create / join ---------------------------------------------------------- */
static void *square(void *arg)
{
    long v = (long)arg;
    return (void *)(v * v);
}

static void test_create_join(void)
{
    enum { N = 8 };
    pthread_t t[N];
    for (long i = 0; i < N; i++)
        REQUIRE(pthread_create(&t[i], NULL, square, (void *)(i + 1)) == 0);
    for (long i = N - 1; i >= 0; i--) {         /* joined in reverse order */
        void *ret = NULL;
        CHECK(pthread_join(t[i], &ret) == 0);
        CHECK((long)ret == (i + 1) * (i + 1));
    }
    CHECK(pthread_equal(pthread_self(), pthread_self()));
}

/* --- mutex ------------------------------------------------------------------ */
static pthread_mutex_t counter_lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;
#define INCREMENTS 20000

static void *incrementer(void *arg)
{
    (void)arg;
    for (int i = 0; i < INCREMENTS; i++) {
        pthread_mutex_lock(&counter_lock);
        long v = counter;
        if (i % 500 == 0)
            sched_yield();                      /* give up the CPU while holding the lock */
        counter = v + 1;
        pthread_mutex_unlock(&counter_lock);
    }
    return NULL;
}

static void test_mutex(void)
{
    enum { N = 4 };
    pthread_t t[N];
    counter = 0;
    for (int i = 0; i < N; i++)
        REQUIRE(pthread_create(&t[i], NULL, incrementer, NULL) == 0);
    for (int i = 0; i < N; i++)
        CHECK(pthread_join(t[i], NULL) == 0);
    CHECK(counter == (long)N * INCREMENTS);

    /* trylock, and the error-checking / recursive kinds. */
    pthread_mutex_t m;
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&m, &a);
    CHECK(pthread_mutex_lock(&m) == 0);
    CHECK(pthread_mutex_lock(&m) == EDEADLK);
    CHECK(pthread_mutex_trylock(&m) == EBUSY);
    CHECK(pthread_mutex_unlock(&m) == 0);
    CHECK(pthread_mutex_unlock(&m) == EPERM);
    pthread_mutex_destroy(&m);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&m, &a);
    CHECK(pthread_mutex_lock(&m) == 0 && pthread_mutex_lock(&m) == 0);
    CHECK(pthread_mutex_unlock(&m) == 0 && pthread_mutex_unlock(&m) == 0);
    pthread_mutex_destroy(&m);
    pthread_mutexattr_destroy(&a);
}

/* --- condition variable ping-pong ------------------------------------------- */
static pthread_mutex_t pp_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pp_cond = PTHREAD_COND_INITIALIZER;
static int pp_turn, pp_rounds, pp_errors;
#define PP_ROUNDS 200

static void *pp_player(void *arg)
{
    int me = (int)(long)arg;
    pthread_mutex_lock(&pp_lock);
    while (pp_rounds < PP_ROUNDS) {
        while (pp_turn != me && pp_rounds < PP_ROUNDS)
            pthread_cond_wait(&pp_cond, &pp_lock);
        if (pp_rounds >= PP_ROUNDS)
            break;
        if (pp_turn != me)
            pp_errors++;
        pp_rounds++;
        pp_turn = !me;
        pthread_cond_broadcast(&pp_cond);
    }
    pthread_mutex_unlock(&pp_lock);
    return NULL;
}

static void test_cond(void)
{
    pthread_t a, b;
    pp_turn = pp_rounds = pp_errors = 0;
    REQUIRE(pthread_create(&a, NULL, pp_player, (void *)0) == 0);
    REQUIRE(pthread_create(&b, NULL, pp_player, (void *)1) == 0);
    CHECK(pthread_join(a, NULL) == 0 && pthread_join(b, NULL) == 0);
    CHECK(pp_rounds == PP_ROUNDS && pp_errors == 0);
}

/* --- timed waits ------------------------------------------------------------ */
static void test_timeouts(void)
{
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    struct timespec ts;

    /* Default condvar clock: CLOCK_REALTIME, absolute deadline. */
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 100 * 1000000L;
    if (ts.tv_nsec >= 1000000000L)
        ts.tv_sec++, ts.tv_nsec -= 1000000000L;
    long long t0 = now_ms();
    pthread_mutex_lock(&m);
    int r;
    while ((r = pthread_cond_timedwait(&c, &m, &ts)) == 0)
        ;                                       /* spurious wake-up: wait again */
    pthread_mutex_unlock(&m);
    long long dt = now_ms() - t0;
    CHECK(r == ETIMEDOUT);
    CHECK(dt >= 90 && dt < 5000);
    if (r != ETIMEDOUT || dt < 90 || dt >= 5000)
        printf(NAME ": cond_timedwait(100 ms) returned %d after %lld ms\n", r, dt);

    /* The same against CLOCK_MONOTONIC (a different futex clock flag). */
    pthread_condattr_t ca;
    pthread_cond_t cm;
    pthread_condattr_init(&ca);
    CHECK(pthread_condattr_setclock(&ca, CLOCK_MONOTONIC) == 0);
    pthread_cond_init(&cm, &ca);
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += 50 * 1000000L;
    if (ts.tv_nsec >= 1000000000L)
        ts.tv_sec++, ts.tv_nsec -= 1000000000L;
    t0 = now_ms();
    pthread_mutex_lock(&m);
    while ((r = pthread_cond_timedwait(&cm, &m, &ts)) == 0)
        ;
    pthread_mutex_unlock(&m);
    dt = now_ms() - t0;
    CHECK(r == ETIMEDOUT && dt >= 45 && dt < 5000);
    pthread_cond_destroy(&cm);
    pthread_condattr_destroy(&ca);

    /* A deadline already in the past times out immediately. */
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec -= 1;
    pthread_mutex_lock(&m);
    CHECK(pthread_cond_timedwait(&c, &m, &ts) == ETIMEDOUT);
    pthread_mutex_unlock(&m);

    /* Semaphore with nothing to take. */
    sem_t s;
    sem_init(&s, 0, 0);
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += 50 * 1000000L;
    if (ts.tv_nsec >= 1000000000L)
        ts.tv_sec++, ts.tv_nsec -= 1000000000L;
    t0 = now_ms();
    errno = 0;
    while ((r = sem_timedwait(&s, &ts)) == -1 && errno == EINTR)
        ;
    dt = now_ms() - t0;
    CHECK(r == -1 && errno == ETIMEDOUT && dt >= 45 && dt < 5000);
    errno = 0;
    CHECK(sem_trywait(&s) == -1 && errno == EAGAIN);
    sem_destroy(&s);
}

/* --- pthread_once ----------------------------------------------------------- */
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int once_runs;

static void once_fn(void)
{
    sched_yield();
    once_runs++;
}

static void *once_caller(void *arg)
{
    (void)arg;
    pthread_once(&once, once_fn);
    return (void *)(long)once_runs;
}

static void test_once(void)
{
    enum { N = 4 };
    pthread_t t[N];
    for (int i = 0; i < N; i++)
        REQUIRE(pthread_create(&t[i], NULL, once_caller, NULL) == 0);
    for (int i = 0; i < N; i++) {
        void *ret;
        CHECK(pthread_join(t[i], &ret) == 0 && (long)ret == 1);
    }
    CHECK(once_runs == 1);
}

/* --- thread-local storage --------------------------------------------------- */
static __thread long tls_var = 1000;
static __thread char tls_buf[256];
static pthread_key_t key;
static int key_destroyed;
static pthread_mutex_t key_lock = PTHREAD_MUTEX_INITIALIZER;

static void key_dtor(void *v)
{
    pthread_mutex_lock(&key_lock);
    key_destroyed += (int)(long)v;
    pthread_mutex_unlock(&key_lock);
}

static void *tls_user(void *arg)
{
    long id = (long)arg;
    if (tls_var != 1000 || tls_buf[0] != 0)     /* fresh copy of the initial image */
        return (void *)1;
    if (pthread_getspecific(key) != NULL)
        return (void *)2;
    tls_var = id;
    memset(tls_buf, (int)id, sizeof tls_buf);
    pthread_setspecific(key, (void *)id);
    for (int i = 0; i < 20; i++) {
        sched_yield();                          /* let the others scribble on theirs */
        if (tls_var != id || tls_buf[255] != (char)id || pthread_getspecific(key) != (void *)id)
            return (void *)3;
    }
    return (void *)&tls_var;                    /* each thread has its own address */
}

static void test_tls(void)
{
    enum { N = 6 };
    pthread_t t[N];
    void *addr[N];
    REQUIRE(pthread_key_create(&key, key_dtor) == 0);
    key_destroyed = 0;
    tls_var = 4242;
    for (long i = 0; i < N; i++)
        REQUIRE(pthread_create(&t[i], NULL, tls_user, (void *)(i + 1)) == 0);
    for (int i = 0; i < N; i++) {
        CHECK(pthread_join(t[i], &addr[i]) == 0);
        CHECK((unsigned long)addr[i] > 3);
        CHECK(addr[i] != (void *)&tls_var);
    }
    CHECK(tls_var == 4242);                     /* main's copy untouched */
    CHECK(key_destroyed == 1 + 2 + 3 + 4 + 5 + 6);      /* every destructor ran */
    CHECK(pthread_key_delete(key) == 0);
}

/* --- semaphores: bounded producer / consumer -------------------------------- */
static sem_t sem_items, sem_space;
static pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
static int q[4], q_head, q_tail;
#define ITEMS 300

static void sem_down(sem_t *s)
{
    while (sem_wait(s) == -1 && errno == EINTR)
        ;
}

static void *producer(void *arg)
{
    (void)arg;
    for (int i = 1; i <= ITEMS; i++) {
        sem_down(&sem_space);
        pthread_mutex_lock(&q_lock);
        q[q_tail++ % 4] = i;
        pthread_mutex_unlock(&q_lock);
        sem_post(&sem_items);
    }
    return NULL;
}

static void *consumer(void *arg)
{
    long sum = 0, last = 0, ordered = 1;
    (void)arg;
    for (int i = 0; i < ITEMS; i++) {
        sem_down(&sem_items);
        pthread_mutex_lock(&q_lock);
        int v = q[q_head++ % 4];
        pthread_mutex_unlock(&q_lock);
        sem_post(&sem_space);
        ordered &= v == last + 1;
        last = v;
        sum += v;
    }
    return (void *)(ordered ? sum : -1);
}

static void test_sem(void)
{
    pthread_t p, c;
    void *ret;
    int v = -1;
    q_head = q_tail = 0;
    REQUIRE(sem_init(&sem_items, 0, 0) == 0 && sem_init(&sem_space, 0, 4) == 0);
    REQUIRE(pthread_create(&c, NULL, consumer, NULL) == 0);
    REQUIRE(pthread_create(&p, NULL, producer, NULL) == 0);
    CHECK(pthread_join(p, NULL) == 0 && pthread_join(c, &ret) == 0);
    CHECK((long)ret == (long)ITEMS * (ITEMS + 1) / 2);
    CHECK(sem_getvalue(&sem_space, &v) == 0 && v == 4);
    CHECK(sem_getvalue(&sem_items, &v) == 0 && v == 0);
    sem_destroy(&sem_items);
    sem_destroy(&sem_space);
}

/* --- rwlock ----------------------------------------------------------------- */
static pthread_rwlock_t rw = PTHREAD_RWLOCK_INITIALIZER;
static long rw_a, rw_b;

static void *rw_reader(void *arg)
{
    long torn = 0;
    (void)arg;
    for (int i = 0; i < 2000; i++) {
        pthread_rwlock_rdlock(&rw);
        long a = rw_a;
        if (i % 200 == 0)
            sched_yield();
        torn += a != rw_b;                      /* a writer got in while we were reading */
        pthread_rwlock_unlock(&rw);
    }
    return (void *)torn;
}

static void *rw_writer(void *arg)
{
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        pthread_rwlock_wrlock(&rw);
        rw_a++;
        if (i % 100 == 0)
            sched_yield();
        rw_b++;
        pthread_rwlock_unlock(&rw);
    }
    return NULL;
}

static void test_rwlock(void)
{
    pthread_t r[3], w[2];
    rw_a = rw_b = 0;
    for (int i = 0; i < 3; i++)
        REQUIRE(pthread_create(&r[i], NULL, rw_reader, NULL) == 0);
    for (int i = 0; i < 2; i++)
        REQUIRE(pthread_create(&w[i], NULL, rw_writer, NULL) == 0);
    for (int i = 0; i < 3; i++) {
        void *torn;
        CHECK(pthread_join(r[i], &torn) == 0 && (long)torn == 0);
    }
    for (int i = 0; i < 2; i++)
        CHECK(pthread_join(w[i], NULL) == 0);
    CHECK(rw_a == 2000 && rw_b == 2000);
    /* Two read locks may be held at once; a write lock then is refused. */
    CHECK(pthread_rwlock_rdlock(&rw) == 0 && pthread_rwlock_tryrdlock(&rw) == 0);
    CHECK(pthread_rwlock_trywrlock(&rw) == EBUSY);
    CHECK(pthread_rwlock_unlock(&rw) == 0 && pthread_rwlock_unlock(&rw) == 0);
    CHECK(pthread_rwlock_trywrlock(&rw) == 0 && pthread_rwlock_unlock(&rw) == 0);
}

/* --- barrier ---------------------------------------------------------------- */
static pthread_barrier_t barrier;
static int before_barrier, barrier_early;

static void *barrier_user(void *arg)
{
    (void)arg;
    __sync_fetch_and_add(&before_barrier, 1);
    int r = pthread_barrier_wait(&barrier);
    if (before_barrier != 4)                    /* released before everybody arrived */
        __sync_fetch_and_add(&barrier_early, 1);
    return (void *)(long)(r == PTHREAD_BARRIER_SERIAL_THREAD ? 1 : r == 0 ? 0 : 100);
}

static void test_barrier(void)
{
    pthread_t t[4];
    long serial = 0;
    before_barrier = barrier_early = 0;
    REQUIRE(pthread_barrier_init(&barrier, NULL, 4) == 0);
    for (int i = 0; i < 4; i++) {
        REQUIRE(pthread_create(&t[i], NULL, barrier_user, NULL) == 0);
        if (i < 3)
            sleep_ms(5);                        /* the early ones really have to wait */
    }
    for (int i = 0; i < 4; i++) {
        void *ret;
        CHECK(pthread_join(t[i], &ret) == 0);
        serial += (long)ret;
    }
    CHECK(serial == 1);                         /* exactly one "serial" thread */
    CHECK(barrier_early == 0);
    pthread_barrier_destroy(&barrier);
}

/* --- detached threads ------------------------------------------------------- */
static sem_t detached_done;

static void *detached_fn(void *arg)
{
    sem_post((sem_t *)arg);
    return NULL;
}

static void test_detached(void)
{
    pthread_attr_t attr;
    pthread_t t;
    int state = -1;
    REQUIRE(sem_init(&detached_done, 0, 0) == 0);
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    CHECK(pthread_attr_getdetachstate(&attr, &state) == 0 && state == PTHREAD_CREATE_DETACHED);
    for (int i = 0; i < 5; i++)
        REQUIRE(pthread_create(&t, &attr, detached_fn, &detached_done) == 0);
    pthread_attr_destroy(&attr);
    /* And one detached after the fact. */
    REQUIRE(pthread_create(&t, NULL, detached_fn, &detached_done) == 0);
    CHECK(pthread_detach(t) == 0);
    for (int i = 0; i < 6; i++)
        sem_down(&detached_done);
    sleep_ms(20);                               /* let them finish exiting on their own */

    /* A small explicit stack size is honoured as well. */
    pthread_attr_init(&attr);
    CHECK(pthread_attr_setstacksize(&attr, 256 * 1024) == 0);
    REQUIRE(pthread_create(&t, &attr, square, (void *)9) == 0);
    void *ret;
    CHECK(pthread_join(t, &ret) == 0 && (long)ret == 81);
    pthread_attr_destroy(&attr);
}

/* --- a blocked read() woken by another thread's write() --------------------- */
static void *pipe_reader(void *arg)
{
    int fd = *(int *)arg;
    char buf[8] = { 0 };
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) == -1 && errno == EINTR)
        ;
    return (void *)(long)(n == 4 && memcmp(buf, "wake", 4) == 0 ? gettid() : -1);
}

static void test_blocking_io(void)
{
    int p[2];
    pthread_t t;
    void *ret;
    REQUIRE(pipe(p) == 0);
    REQUIRE(pthread_create(&t, NULL, pipe_reader, &p[0]) == 0);
    sleep_ms(30);                               /* the reader is asleep in the kernel now */
    CHECK(write(p[1], "wake", 4) == 4);
    CHECK(pthread_join(t, &ret) == 0);
    CHECK((long)ret > 0 && (long)ret != gettid());
    /* File descriptors are shared: one closed by a thread is closed for everyone. */
    close(p[0]);
    close(p[1]);
}

/* --- identity --------------------------------------------------------------- */
struct ids { pid_t pid, tid, ppid; };

static void *id_fn(void *arg)
{
    struct ids *ids = arg;
    ids->pid = getpid();
    ids->tid = gettid();
    ids->ppid = getppid();
    return NULL;
}

static void test_ids(void)
{
    enum { N = 4 };
    pthread_t t[N];
    struct ids ids[N];
    CHECK(gettid() == getpid());                /* the main thread is the group leader */
    for (int i = 0; i < N; i++)
        REQUIRE(pthread_create(&t[i], NULL, id_fn, &ids[i]) == 0);
    for (int i = 0; i < N; i++)
        CHECK(pthread_join(t[i], NULL) == 0);
    for (int i = 0; i < N; i++) {
        CHECK(ids[i].pid == getpid());
        CHECK(ids[i].ppid == getppid());
        CHECK(ids[i].tid != getpid() && ids[i].tid > 0);    /* (tids may be recycled once joined) */
    }
    /* Two threads alive at the same time certainly have different tids. */
    int p[2];
    pthread_t a, b;
    void *ra, *rb;
    REQUIRE(pipe(p) == 0);
    REQUIRE(pthread_create(&a, NULL, pipe_reader, &p[0]) == 0);
    REQUIRE(pthread_create(&b, NULL, pipe_reader, &p[0]) == 0);
    sleep_ms(10);
    CHECK(write(p[1], "wake", 4) == 4);
    sleep_ms(10);
    CHECK(write(p[1], "wake", 4) == 4);
    CHECK(pthread_join(a, &ra) == 0 && pthread_join(b, &rb) == 0);
    CHECK((long)ra > 0 && (long)rb > 0 && ra != rb);
    close(p[0]);
    close(p[1]);

    cpu_set_t set;
    CPU_ZERO(&set);
    CHECK(sched_getaffinity(0, sizeof set, &set) == 0);
    CHECK(CPU_COUNT(&set) >= 1);
    if (on_pomelo())
        CHECK(CPU_COUNT(&set) >= 1);
}

/* --- signals and threads ---------------------------------------------------- */
static volatile pid_t handler_tid;
static volatile sig_atomic_t handler_hits;

static void record_tid(int sig)
{
    (void)sig;
    handler_tid = gettid();
    handler_hits++;
}

static void install(int sig, void (*fn)(int))
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sigemptyset(&sa.sa_mask);
    REQUIRE(sigaction(sig, &sa, NULL) == 0);
}

struct sig_thread {
    sem_t ready;
    pid_t tid;
    int unblock;                                /* signal to unblock first, or 0 */
    volatile int stop;
};

static void *sig_waiter(void *arg)
{
    struct sig_thread *st = arg;
    st->tid = gettid();
    if (st->unblock) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, st->unblock);
        pthread_sigmask(SIG_UNBLOCK, &set, NULL);
    }
    sem_post(&st->ready);
    while (!st->stop)
        sleep_ms(2);                            /* interrupted sleeps are simply resumed */
    return NULL;
}

static void test_signals(void)
{
    struct sig_thread a = { .unblock = 0 }, b = { .unblock = 0 };
    pthread_t ta, tb;

    /* pthread_kill: the handler runs in exactly the thread that was targeted. */
    install(SIGUSR1, record_tid);
    sem_init(&a.ready, 0, 0);
    sem_init(&b.ready, 0, 0);
    REQUIRE(pthread_create(&ta, NULL, sig_waiter, &a) == 0);
    REQUIRE(pthread_create(&tb, NULL, sig_waiter, &b) == 0);
    sem_down(&a.ready);
    sem_down(&b.ready);
    handler_tid = 0;
    handler_hits = 0;
    CHECK(pthread_kill(tb, SIGUSR1) == 0);
    for (int i = 0; i < 1000 && handler_hits == 0; i++)
        sleep_ms(2);
    CHECK(handler_hits == 1 && handler_tid == b.tid);
    CHECK(pthread_kill(ta, SIGUSR1) == 0);
    for (int i = 0; i < 1000 && handler_hits == 1; i++)
        sleep_ms(2);
    CHECK(handler_hits == 2 && handler_tid == a.tid);
    CHECK(pthread_kill(pthread_self(), SIGUSR1) == 0);      /* to ourselves: synchronous */
    CHECK(handler_hits == 3 && handler_tid == gettid());
    CHECK(pthread_kill(ta, 0) == 0);                        /* existence probe */
    a.stop = b.stop = 1;
    CHECK(pthread_join(ta, NULL) == 0 && pthread_join(tb, NULL) == 0);

    /* Process-directed signal: main and thread A block it, thread B does not ->
     * it must be delivered to B. */
    install(SIGUSR2, record_tid);
    sigset_t set, old, cur;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, &old) == 0);
    a = (struct sig_thread){ .unblock = 0 };                /* inherits the blocked mask */
    b = (struct sig_thread){ .unblock = SIGUSR2 };
    sem_init(&a.ready, 0, 0);
    sem_init(&b.ready, 0, 0);
    REQUIRE(pthread_create(&ta, NULL, sig_waiter, &a) == 0);
    REQUIRE(pthread_create(&tb, NULL, sig_waiter, &b) == 0);
    sem_down(&a.ready);
    sem_down(&b.ready);
    handler_tid = 0;
    handler_hits = 0;
    CHECK(kill(getpid(), SIGUSR2) == 0);
    for (int i = 0; i < 1000 && handler_hits == 0; i++)
        sleep_ms(2);
    CHECK(handler_hits == 1);
    CHECK(handler_tid == b.tid);
    if (handler_tid != b.tid)
        printf(NAME ": SIGUSR2 handled by tid %d; main %d (blocked), A %d (blocked), B %d\n",
               (int)handler_tid, (int)gettid(), (int)a.tid, (int)b.tid);
    /* Masks are per thread: B unblocking it did not change ours. */
    CHECK(pthread_sigmask(SIG_BLOCK, NULL, &cur) == 0 && sigismember(&cur, SIGUSR2));

    /* A thread-directed signal to a thread that blocks it stays pending for that
     * thread; it is not handed to B even though B could take it. */
    handler_hits = 0;
    CHECK(pthread_kill(ta, SIGUSR2) == 0);
    sleep_ms(30);
    CHECK(handler_hits == 0);
    a.stop = b.stop = 1;
    CHECK(pthread_join(ta, NULL) == 0 && pthread_join(tb, NULL) == 0);
    CHECK(handler_hits == 0);
    CHECK(pthread_sigmask(SIG_SETMASK, &old, NULL) == 0);
    CHECK(handler_hits == 0);                   /* A's pending signal died with A */
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
}

/* --- pthread_exit from nested calls ----------------------------------------- */
/* Called through a pointer so the compiler cannot treat the call as "noreturn"
 * and fold the recursion away. */
static void (*volatile exit_thread)(void *) = pthread_exit;

static __attribute__((noinline)) void deep(int n)
{
    volatile char pad[512];
    pad[0] = (char)n;
    if (n == 0) {
        exit_thread((void *)77L);
        return;                                 /* not reached */
    }
    deep(n - 1);
    pad[1] = pad[0];                            /* keeps this from becoming a tail call */
}

static void *nested_exit(void *arg)
{
    (void)arg;
    deep(10);
    return (void *)1L;                          /* not reached */
}

static void test_pthread_exit(void)
{
    pthread_t t;
    void *ret = NULL;
    REQUIRE(pthread_create(&t, NULL, nested_exit, NULL) == 0);
    CHECK(pthread_join(t, &ret) == 0 && (long)ret == 77);
}

/* --- whole-process behaviour, each case in a forked child ------------------- */
static int report_fd = -1;

static void *late_worker(void *arg)
{
    (void)arg;
    sleep_ms(60);                               /* main is long gone by now */
    if (write(report_fd, "L", 1) != 1)
        _exit(50);
    return NULL;                                /* last thread returning ends the process: status 0 */
}

static void *exit_caller(void *arg)
{
    (void)arg;
    exit(33);
}

static void *aborter(void *arg)
{
    (void)arg;
    abort();
}

static void *segv_fn(void *arg)
{
    *(volatile int *)arg = 1;                   /* arg is an unmapped address */
    return NULL;
}

static void *exec_fn(void *arg)
{
    char *path = arg;
    char *argv[] = { path, NULL };
    char *envp[] = { NULL };
    execve(path, argv, envp);
    _exit(51);
}

static volatile int forever = 1;

static void *sleeper(void *arg)
{
    (void)arg;
    while (forever)
        sleep_ms(1000);
    return NULL;
}

/* Child helper: start `fn` in a second thread, main then just sleeps. */
static void child_with_thread(void *(*fn)(void *), void *arg)
{
    pthread_t t;
    if (pthread_create(&t, NULL, fn, arg) != 0)
        _exit(52);
    for (;;)
        sleep_ms(1000);
}

static void test_process_exit(void)
{
    /* Main thread leaves with pthread_exit; the process lives until the worker is done. */
    int p[2];
    char c = 0;
    REQUIRE(pipe(p) == 0);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        pthread_t t;
        close(p[0]);
        report_fd = p[1];
        if (pthread_create(&t, NULL, late_worker, NULL) != 0)
            _exit(52);
        pthread_exit(NULL);
    }
    close(p[1]);
    long long t0 = now_ms();
    CHECK(read(p[0], &c, 1) == 1 && c == 'L');  /* the worker did run to the end */
    CHECK(read(p[0], &c, 1) == 0);              /* EOF only once the process is really gone */
    CHECK(now_ms() - t0 >= 50);
    CHECK_CHILD_EXIT(pid, 0);
    close(p[0]);

    /* exit() from a non-main thread ends everything, with that status. */
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        child_with_thread(exit_caller, NULL);
    CHECK_CHILD_EXIT(pid, 33);

    /* A fatal signal raised in a non-main thread kills the whole process. */
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
        child_with_thread(aborter, NULL);
    CHECK(killed_by(wait_for(pid), SIGABRT));
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        child_with_thread(segv_fn, (void *)16);
    }
    CHECK(killed_by(wait_for(pid), SIGSEGV));

    /* SIGKILL from outside takes all threads down, sleeping or not. */
    REQUIRE(pipe(p) == 0);
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        pthread_t t;
        close(p[0]);
        for (int i = 0; i < 3; i++)
            if (pthread_create(&t, NULL, sleeper, NULL) != 0)
                _exit(52);
        if (write(p[1], "r", 1) != 1)
            _exit(53);
        sleeper(NULL);
    }
    close(p[1]);
    CHECK(read(p[0], &c, 1) == 1);
    CHECK(kill(pid, SIGKILL) == 0);
    CHECK(killed_by(wait_for(pid), SIGKILL));
    CHECK(read(p[0], &c, 1) == 0);              /* every thread's copy of the fd is closed */
    close(p[0]);
}

static sem_t fork_hold;

static void *held(void *arg)
{
    (void)arg;
    sem_down(&fork_hold);
    return (void *)5L;
}

static void test_fork_exec(void)
{
    /* fork() while other threads exist: the child has only the forking thread. */
    pthread_t t[3];
    REQUIRE(sem_init(&fork_hold, 0, 0) == 0);
    for (int i = 0; i < 3; i++)
        REQUIRE(pthread_create(&t[i], NULL, held, NULL) == 0);
    sleep_ms(10);
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        /* The child is single-threaded but fully functional: heap, TLS, new threads. */
        pthread_t ct;
        void *ret = NULL;
        char *m = malloc(100000);
        if (!m || gettid() != getpid() || tls_var == 0)
            _exit(60);
        memset(m, 1, 100000);
        free(m);
        if (pthread_create(&ct, NULL, square, (void *)6) != 0 || pthread_join(ct, &ret) != 0)
            _exit(61);
        _exit((long)ret == 36 ? 21 : 62);
    }
    CHECK_CHILD_EXIT(pid, 21);
    for (int i = 0; i < 3; i++)
        sem_post(&fork_hold);
    for (int i = 0; i < 3; i++) {
        void *ret;
        CHECK(pthread_join(t[i], &ret) == 0 && (long)ret == 5);     /* ours were unaffected */
    }
    sem_destroy(&fork_hold);

    /* execve() from a non-main thread replaces the whole process. */
    static char path[512];
    snprintf(path, sizeof path, "%s", bin_path("hello_raw"));
    if (access(path, X_OK) != 0) {
        printf(NAME ": %s missing, skipping exec-from-thread\n", path);
        return;
    }
    pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        int nul = open("/dev/null", O_WRONLY);
        if (nul < 0 || dup2(nul, 1) != 1)
            _exit(63);
        pthread_t extra;
        if (pthread_create(&extra, NULL, sleeper, NULL) != 0)   /* a bystander to destroy */
            _exit(52);
        child_with_thread(exec_fn, path);
    }
    CHECK_CHILD_EXIT(pid, 0);
}

int main(void)
{
    TEST_INIT(NAME);
    test_create_join();
    test_mutex();
    test_cond();
    test_tls();
    test_ids();
    test_signals();
    test_pthread_exit();
    test_process_exit();
    if (FULL) {
        test_timeouts();
        test_once();
        test_sem();
        test_rwlock();
        test_barrier();
        test_detached();
        test_blocking_io();
        test_fork_exec();
    }
    TEST_DONE();
}
