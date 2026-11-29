/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Copyright (C) 2026 pake <pake@fedora.tw> - https://pomelo-os.org
 */
/* The Windows layer sees the logged-in Linux account (docs/LOGIN.md of the desktop image): runs ct_ident.exe through pe_load as root
 * (the historic `pomelo`), as an administrator account (group admin, not elevated), as a standard account, and as root elevated for
 * an administrator (POMELO_ELEVATED_BY), and checks name, profile folders, token (user SID, Administrators / Users membership,
 * elevation), what each may write, and that HKCU is saved in the user's profile.  Needs root; prints a notice and succeeds otherwise. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
static char out[8192];
#define CK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static void has(const char *needle) { if (!strstr(out, needle)) { printf("FAIL: missing '%s' in:\n%s\n", needle, out); fails++; } }
static void hasnt(const char *needle) { if (strstr(out, needle)) { printf("FAIL: unexpected '%s' in:\n%s\n", needle, out); fails++; } }
static void wr(const char *path, const char *text) { FILE *f = fopen(path, "w"); if (f) { fputs(text, f); fclose(f); } }
static char bindir[256];

/* run pe_load ct_ident.exe as uid (gid = uid) with extra environment words, collect stdout */
static void run(int uid, const char *env1, const char *env2)
{
    int p[2];
    if (pipe(p)) { fails++; return; }
    pid_t c = fork();
    if (c == 0) {
        dup2(p[1], 1); close(p[0]); close(p[1]);
        if (uid) { gid_t g[1] = { (gid_t)uid }; if (setgroups(1, g) || setgid(uid) || setuid(uid)) _exit(100); }
        clearenv();
        setenv("PATH", "/bin:/usr/bin", 1);
        if (env1) putenv((char *)env1);
        if (env2) putenv((char *)env2);
        char pe[300], ex[300];
        snprintf(pe, sizeof pe, "%s/pe_load", bindir); snprintf(ex, sizeof ex, "%s/ct_ident.exe", bindir);
        execl(pe, pe, ex, (char *)NULL);
        _exit(127);
    }
    close(p[1]);
    size_t n = 0; ssize_t k;
    while ((k = read(p[0], out + n, sizeof out - 1 - n)) > 0) n += (size_t)k;
    out[n] = 0; close(p[0]);
    int st; waitpid(c, &st, 0);
    for (char *r; (r = strchr(out, '\r')); ) memmove(r, r + 1, strlen(r));   /* CRLF -> LF */
    CK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

int main(int argc, char **argv)
{
    (void)argc;
    if (geteuid() != 0) { puts("t_ident: not root, skipped"); return 0; }
    char *d = strdup(argv[0]); snprintf(bindir, sizeof bindir, "%s", dirname(d));
    /* the account store of the desktop image: passwd, group (admin), machine-id; profiles on C: */
    mkdir("/etc", 0755);
    wr("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\nbob:x:1001:1001:Bob:/home/bob:/bin/sh\n");
    wr("/etc/group", "root:x:0:\nadmin:x:10:alice\nusers:x:100:alice,bob\nalice:x:1000:\nbob:x:1001:\n");
    wr("/etc/machine-id", "0123456789abcdef0123456789abcdef\n");
    mkdir("/c", 0755); mkdir("/c/Users", 0755); mkdir("/c/Windows", 0755); mkdir("/c/Program Files", 0755);
    static const char *users[] = { "alice", "bob" };
    for (int i = 0; i < 2; i++) {
        char dir[200]; int uid = 1000 + i;
        const char *sub[] = { "", "/Documents", "/Desktop", "/AppData", "/AppData/Roaming", "/AppData/Local", "/AppData/Local/Temp", NULL };
        for (int j = 0; sub[j]; j++) { snprintf(dir, sizeof dir, "/c/Users/%s%s", users[i], sub[j]); mkdir(dir, 0700); if (chown(dir, uid, uid)) {} }
    }
    unlink("/c/Users/alice/NTUSER.txt"); unlink("/c/Users/bob/NTUSER.txt");

    /* 1. root, no accounts in play: the historic Windows user pomelo, elevated administrator, one shared registry file */
    run(0, NULL, NULL);
    has("user=pomelo\n"); has("USERNAME=pomelo\n"); has("USERPROFILE=C:\\Users\\pomelo\n"); has("elevated=1\n"); has("isadmin=1\n");
    has("member_administrators=1\n"); has("write_windows=1\n"); has("sid=S-1-5-21-"); has("-500\n");

    unlink("/c/Windows/System32/config/registry.txt");   /* run 1 (the historic root session) put its HKCU into the shared file */
    /* 2. alice: administrator account (group admin), normal process = not elevated (like UAC): limited token */
    run(1000, NULL, NULL);
    has("user=alice\n"); has("USERNAME=alice\n"); has("USERPROFILE=C:\\Users\\alice\n"); has("desktop=C:\\Users\\alice\\Desktop\n");
    has("appdata=C:\\Users\\alice\\AppData\\Roaming\n"); has("computer="); hasnt("computer=\n");
    has("isadmin=0\n"); has("elevated=0\n"); has("elevationtype=3\n"); has("member_administrators=0\n"); has("member_users=1\n");
    has("-1000\n"); has("group=S-1-5-32-544 attr=10\n");
    has("write_profile=1\n"); has("write_windows=0\n"); has("write_programfiles=0\n"); has("hkcu_who=alice\n");
    CK(access("/c/Users/alice/NTUSER.txt", R_OK) == 0);
    { struct stat st; CK(stat("/c/Users/alice/NTUSER.txt", &st) == 0 && st.st_uid == 1000); }

    /* 3. bob: standard account: default token, no Administrators group at all */
    run(1001, NULL, NULL);
    has("user=bob\n"); has("USERPROFILE=C:\\Users\\bob\n"); has("isadmin=0\n"); has("elevationtype=1\n"); has("member_administrators=0\n");
    has("-1001\n"); hasnt("group=S-1-5-32-544"); has("write_windows=0\n"); has("hkcu_who=bob\n");
    CK(access("/c/Users/bob/NTUSER.txt", R_OK) == 0);
    /* the two hives are separate: bob's file does not hold alice's key value, and the shared file holds neither */
    { char *b = NULL; FILE *f = fopen("/c/Users/bob/NTUSER.txt", "r"); if (f) { b = calloc(1, 200000); fread(b, 1, 199999, f); fclose(f); } CK(b && strstr(b, "PomeloIdent")); free(b); }
    { char *b = NULL; FILE *f = fopen("/c/Windows/System32/config/registry.txt", "r"); if (f) { b = calloc(1, 400000); fread(b, 1, 399999, f); fclose(f); } CK(!b || !strstr(b, "PomeloIdent")); free(b); }

    /* 4. root elevated by alice (pomelo-elevate): the Windows view is alice, elevated, full token, may write the machine folders */
    run(0, "POMELO_ELEVATED_BY=alice", "POMELO_ELEVATED_FOR_UID=1000");
    has("user=alice\n"); has("elevated=1\n"); has("isadmin=1\n"); has("elevationtype=2\n"); has("member_administrators=1\n");
    has("write_windows=1\n"); has("write_profile=1\n"); has("hkcu_who=alice\n");
    { struct stat st; CK(stat("/c/Users/alice/NTUSER.txt", &st) == 0 && st.st_uid == 1000); }   /* handed back to alice after the elevated save */

    unlink("/c/Users/alice/NTUSER.txt"); unlink("/c/Users/bob/NTUSER.txt");
    unlink("/etc/passwd"); unlink("/etc/group");
    printf(fails ? "t_ident FAILED (%d)\n" : "t_ident ok\n", fails);
    return fails ? 1 : 0;
}
