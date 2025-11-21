/************************************************************
Copyright (C), 2025, Leon, All Rights Reserved.
Description: 
    获取设备的公网IP地址，通过发送STUN请求获取公网IP。
    支持两种模式：
    1. 默认模式：并发静默查询，只输出IP，成功即退出
    2. 测试模式(-t)：并发测试所有服务器，显示延迟
    
Usage:
    ./myip                     # 默认模式，使用内置服务器
    ./myip server1:port ...    # 默认模式，指定服务器
    ./myip -t                  # 测试模式，测试内置服务器
    ./myip -t server1:port ... # 测试模式，测试指定服务器
    
Author: Leon
Version: 2.0
Date: 2025-11-21 
************************************************************/

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <stdatomic.h>

/* ==================== 配置 ==================== */
#define MAX_SERVERS 512
#define MAX_THREADS 64
#define TIMEOUT_MS 2000
#define SERVER_NAME_MAX 256
#define PORT_MAX 8

/* ==================== STUN 协议定义 ==================== */
#define STUN_BINDING_REQUEST 0x0001
#define STUN_BINDING_RESPONSE 0x0101
#define STUN_ATTR_XOR_MAPPED_ADDRESS 0x0020
#define STUN_ATTR_MAPPED_ADDRESS 0x0001
#define STUN_MAGIC_COOKIE 0x2112A442

typedef struct {
    uint16_t msg_type;
    uint16_t msg_len;
    uint32_t magic_cookie;
    uint8_t tx_id[12];
} stun_hdr_t;

typedef struct {
    uint8_t zero;
    uint8_t family;
    uint16_t port;
    uint32_t addr;
} stun_mapped_addr_t;

/* ==================== 任务结构 ==================== */
typedef struct {
    char server[SERVER_NAME_MAX];
    char port[PORT_MAX];
    char public_ip[INET_ADDRSTRLEN];
    int latency_ms;
    int success;
    int test_mode;
} stun_task_t;

/* ==================== 全局状态 ==================== */
static atomic_int g_found = 0;
static pthread_mutex_t g_print_lock = PTHREAD_MUTEX_INITIALIZER;

/* ==================== 内置服务器列表 ==================== */
static const char *builtin_servers[] = {
    "stun.miwifi.com:3478",
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun2.l.google.com:19302",
    "stun3.l.google.com:19302",
    "stun.freeswitch.org:3478",
    "stun.nextcloud.com:443",
    "stun.justvoip.com:3478",
    "stun.ipfire.org:3478",
    "stun.voipbuster.com:3478",
    "stun.voipstunt.com:3478",
    "stun.voipzoom.com:3478",
};
#define BUILTIN_COUNT (sizeof(builtin_servers) / sizeof(builtin_servers[0]))

/* ==================== 工具函数 ==================== */
static int get_time_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static int parse_server(const char *input, char *host, size_t host_len, 
                        char *port, size_t port_len)
{
    if (!input || !host || !port || host_len < 2 || port_len < 2)
        return -1;

    size_t len = strlen(input);
    if (len == 0 || len >= SERVER_NAME_MAX + PORT_MAX)
        return -1;

    const char *colon = strrchr(input, ':');
    if (!colon || colon == input || colon == input + len - 1)
        return -1;

    size_t hlen = colon - input;
    size_t plen = len - hlen - 1;

    if (hlen >= host_len || plen >= port_len || plen == 0)
        return -1;

    /* 验证端口是纯数字 */
    for (size_t i = 0; i < plen; i++) {
        if (colon[1 + i] < '0' || colon[1 + i] > '9')
            return -1;
    }

    int port_num = atoi(colon + 1);
    if (port_num <= 0 || port_num > 65535)
        return -1;

    memcpy(host, input, hlen);
    host[hlen] = '\0';
    memcpy(port, colon + 1, plen);
    port[plen] = '\0';

    return 0;
}

/* ==================== STUN 协议处理 ==================== */
static void build_stun_request(stun_hdr_t *req)
{
    memset(req, 0, sizeof(*req));
    req->msg_type = htons(STUN_BINDING_REQUEST);
    req->msg_len = 0;
    req->magic_cookie = htonl(STUN_MAGIC_COOKIE);

    /* 使用线程安全的随机数 */
    unsigned int seed = (unsigned int)(time(NULL) ^ pthread_self());
    for (int i = 0; i < 12; i++)
        req->tx_id[i] = (uint8_t)rand_r(&seed);
}

static int parse_stun_response(const uint8_t *buf, int len, char *ip_out)
{
    if (len < (int)sizeof(stun_hdr_t))
        return -1;

    const stun_hdr_t *hdr = (const stun_hdr_t *)buf;
    if (ntohs(hdr->msg_type) != STUN_BINDING_RESPONSE)
        return -1;
    if (ntohl(hdr->magic_cookie) != STUN_MAGIC_COOKIE)
        return -1;

    const uint8_t *ptr = buf + sizeof(stun_hdr_t);
    int remaining = ntohs(hdr->msg_len);

    while (remaining >= 4) {
        uint16_t attr_type = ntohs(*(uint16_t *)ptr);
        uint16_t attr_len = ntohs(*(uint16_t *)(ptr + 2));

        if (remaining < 4 + (int)attr_len)
            break;

        if ((attr_type == STUN_ATTR_MAPPED_ADDRESS || 
             attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS) &&
            attr_len >= sizeof(stun_mapped_addr_t)) {
            
            const stun_mapped_addr_t *ma = (const stun_mapped_addr_t *)(ptr + 4);
            if (ma->family == 0x01) {
                uint32_t addr;
                if (attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS)
                    addr = ntohl(ma->addr) ^ STUN_MAGIC_COOKIE;
                else
                    addr = ntohl(ma->addr);

                struct in_addr in;
                in.s_addr = htonl(addr);
                inet_ntop(AF_INET, &in, ip_out, INET_ADDRSTRLEN);
                return 0;
            }
        }

        /* 4字节对齐 */
        int padded = (attr_len + 3) & ~3;
        ptr += 4 + padded;
        remaining -= 4 + padded;
    }
    return -1;
}

/* ==================== STUN 查询 ==================== */
static int query_stun(const char *host, const char *port, 
                      char *ip_out, int *latency_ms)
{
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;

    int t_start = get_time_ms();

    if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
        return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }

    /* 设置超时 */
    struct timeval tv = {.tv_sec = TIMEOUT_MS / 1000, 
                         .tv_usec = (TIMEOUT_MS % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    stun_hdr_t req;
    build_stun_request(&req);

    int ret = -1;
    if (sendto(fd, &req, sizeof(req), 0, res->ai_addr, res->ai_addrlen) > 0) {
        uint8_t buf[512];
        socklen_t addrlen = res->ai_addrlen;
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, res->ai_addr, &addrlen);
        
        if (n > 0 && parse_stun_response(buf, (int)n, ip_out) == 0) {
            *latency_ms = get_time_ms() - t_start;
            ret = 0;
        }
    }

    close(fd);
    freeaddrinfo(res);
    return ret;
}

/* ==================== 工作线程 ==================== */
static void *worker_thread(void *arg)
{
    stun_task_t *task = (stun_task_t *)arg;

    /* 默认模式下，如果已找到结果则跳过 */
    if (!task->test_mode && atomic_load(&g_found))
        return NULL;

    task->success = (query_stun(task->server, task->port, 
                                task->public_ip, &task->latency_ms) == 0);

    if (task->success && !task->test_mode) {
        /* 原子设置，仅第一个成功的线程输出 */
        int expected = 0;
        if (atomic_compare_exchange_strong(&g_found, &expected, 1)) {
            printf("%s\n", task->public_ip);
        }
    }

    return NULL;
}

/* ==================== 主逻辑 ==================== */
static int run_tasks(stun_task_t *tasks, int count, int test_mode)
{
    pthread_t threads[MAX_SERVERS];
    int thread_count = 0;

    /* 分批启动线程，避免过多并发 */
    for (int batch_start = 0; batch_start < count; batch_start += MAX_THREADS) {
        int batch_end = batch_start + MAX_THREADS;
        if (batch_end > count) batch_end = count;

        /* 启动本批次线程 */
        for (int i = batch_start; i < batch_end; i++) {
            tasks[i].test_mode = test_mode;
            if (pthread_create(&threads[i], NULL, worker_thread, &tasks[i]) != 0) {
                tasks[i].success = 0;
            }
        }

        /* 等待本批次完成 */
        for (int i = batch_start; i < batch_end; i++) {
            pthread_join(threads[i], NULL);

            /* 默认模式：找到即退出 */
            if (!test_mode && atomic_load(&g_found))
                goto done;
        }
    }

done:
    /* 测试模式：打印所有结果 */
    if (test_mode) {
        for (int i = 0; i < count; i++) {
            if (tasks[i].success) {
                printf("%-20s %6d ms     %s:%s\n", 
                       tasks[i].public_ip, tasks[i].latency_ms, tasks[i].server, tasks[i].port);
            } else {
                printf("%-20s %6d ms     %s:%s\n", "FAILED", TIMEOUT_MS, tasks[i].server, tasks[i].port);
            }
        }
    }     
    return atomic_load(&g_found) ? 0 : 1;
}

int main(int argc, char *argv[])
{
    int test_mode = 0;
    int arg_start = 1;

    /* 解析 -t 参数 */
    if (argc > 1 && strcmp(argv[1], "-t") == 0) {
        test_mode = 1;
        arg_start = 2;
    }

    /* 确定服务器列表 */
    const char **servers;
    int server_count;

    if (argc > arg_start) {
        servers = (const char **)&argv[arg_start];
        server_count = argc - arg_start;
    } else {
        servers = builtin_servers;
        server_count = BUILTIN_COUNT;
    }

    if (server_count > MAX_SERVERS)
        server_count = MAX_SERVERS;

    /* 构建任务列表 */
    stun_task_t *tasks = calloc(server_count, sizeof(stun_task_t));
    if (!tasks) {
        if (test_mode) fprintf(stderr, "Memory allocation failed\n");
        return 1;
    }

    int valid_count = 0;
    for (int i = 0; i < server_count; i++) {
        stun_task_t *t = &tasks[valid_count];
        if (parse_server(servers[i], t->server, sizeof(t->server),
                         t->port, sizeof(t->port)) == 0) {
            valid_count++;
        } else if (test_mode) {
            fprintf(stderr, "Invalid server format: %s\n", servers[i]);
        }
    }

    if (valid_count == 0) {
        if (test_mode) fprintf(stderr, "No valid servers\n");
        free(tasks);
        return 1;
    }

    int ret = run_tasks(tasks, valid_count, test_mode);
    free(tasks);
    return ret;
}