#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>

int main(int argc, char **argv) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, "ghostd", 6);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + 1 + 6;
    if (connect(s, (struct sockaddr *)&addr, len) < 0) {
        perror("connect"); return 1;
    }
    char buf[4096]; int off = 0;
    for (int i = 1; i < argc; i++)
        off += snprintf(buf + off, sizeof(buf) - off, "%s%s",
                        argv[i], (i + 1 < argc) ? " " : "");
    buf[off++] = '\n';
    write(s, buf, off);
    char out[4096]; ssize_t n;
    while ((n = read(s, out, sizeof(out))) > 0)
        write(1, out, n);
    return 0;
}
