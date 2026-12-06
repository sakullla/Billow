// Smoke test of the Rust kernel C ABI on iOS (T7).
//
// It links libapp.a exactly like the BillowRust extension does and exercises
// the documented contract:
//   * billow_ios_vpn_version is non-empty (the extension's link gate);
//   * billow_ios_vpn_stats reports a JSON object (two-call sizing protocol);
//   * billow_ios_vpn_selected is -1 before the host wrote engine.json;
//   * billow_ios_vpn_start fails with a malloc'd message when config.yaml is
//     missing, and frees with billow_ios_vpn_free_error;
//   * a real configuration starts, a device UDP datagram reaches a local echo
//     server through the DIRECT outbound and the reply comes back through
//     port->write;
//   * billow_ios_vpn_stop releases everything and start can run again.
//
// Usage: rust-kernel-smoke [udp-echo-port]
// Exit status 0 when every check passed.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "billow_ios_vpn.h"

static int failures = 0;

#define CHECK(condition, name)                                                 \
    do {                                                                       \
        if (condition) {                                                       \
            printf("ok %s\n", name);                                           \
        } else {                                                               \
            printf("fail %s\n", name);                                         \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static uint8_t last_packet[4096];
static size_t last_length;
static atomic_int emitted;

struct input_batch { const uint8_t *packet; uint32_t length; };
static int32_t visit_batch(const void *context, const void *sink, billow_ios_ingest_fn ingest) {
    const struct input_batch *batch = context;
    return ingest(sink, batch->packet, batch->length);
}

static int64_t on_write(void *ctx, void *packet, uint32_t length) {
    (void)ctx;
    if (length <= sizeof(last_packet)) {
        memcpy(last_packet, packet, length);
        last_length = length;
        emitted++;
    }
    return 0;
}

static int64_t on_write_batch(void *ctx, const void *const *packets,
                              const uint32_t *lengths, uint32_t count) {
    if (!packets || !lengths || count == 0 || count > 32) return -1;
    for (uint32_t i = 0; i < count; ++i) {
        on_write(ctx, (void *)packets[i], lengths[i]);
    }
    return 0;
}

static uint16_t ip_checksum(const uint8_t *bytes, size_t length) {
    uint32_t sum = 0;
    for (size_t index = 0; index + 1 < length; index += 2) {
        sum += (uint32_t)((bytes[index] << 8) | bytes[index + 1]);
    }
    if (length & 1) {
        sum += (uint32_t)(bytes[length - 1] << 8);
    }
    while (sum > 0xffff) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

/// Build one IPv4/UDP packet with device source 198.18.0.2 and a zero UDP
/// checksum (allowed for IPv4 and accepted by the kernel).
static size_t build_udp(uint8_t *out, const uint8_t dst[4], uint16_t src_port,
                        uint16_t dst_port, const uint8_t *payload, size_t payload_length) {
    size_t total = 20 + 8 + payload_length;
    memset(out, 0, total);
    out[0] = 0x45;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)total;
    out[6] = 0x40; // DF
    out[8] = 64;   // TTL
    out[9] = 17;   // UDP
    out[12] = 198;
    out[13] = 18;
    out[14] = 0;
    out[15] = 2;
    memcpy(out + 16, dst, 4);
    uint16_t checksum = ip_checksum(out, 20);
    out[10] = (uint8_t)(checksum >> 8);
    out[11] = (uint8_t)checksum;
    out[20] = (uint8_t)(src_port >> 8);
    out[21] = (uint8_t)src_port;
    out[22] = (uint8_t)(dst_port >> 8);
    out[23] = (uint8_t)dst_port;
    out[24] = (uint8_t)((8 + payload_length) >> 8);
    out[25] = (uint8_t)(8 + payload_length);
    memcpy(out + 28, payload, payload_length);
    return total;
}

static int write_config(const char *dir, uint16_t mixed_port, uint16_t anytls_port,
                        int disable_ipv6, int duplicate_nodes) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/config.yaml", dir);
    FILE *file = fopen(path, "w");
    if (file == NULL) {
        return 0;
    }
    fprintf(file, "# Billow packet configuration JSON v1\n{\"mixed-port\":%u,", mixed_port);
    if (disable_ipv6) {
        fputs("\"ipv6\":false,", file);
    }
    if (duplicate_nodes) {
        fputs("\"proxies\":[{\"name\":\"duplicate\",\"type\":\"direct\"},"
              "{\"name\":\"duplicate\",\"type\":\"direct\"}],\"rules\":[\"MATCH,DIRECT\"]", file);
    } else if (anytls_port != 0) {
        fprintf(file, "\"proxies\":[{\"name\":\"smoke-peer\",\"type\":\"anytls\",\"server\":\"127.0.0.1\",\"port\":%u,"
                      "\"udp\":true,\"password\":\"ios-smoke-peer\",\"skip-cert-verify\":true}],\"rules\":[\"MATCH,smoke-peer\"]", anytls_port);
    } else {
        fputs("\"rules\":[\"MATCH,DIRECT\"]", file);
    }
    fputs("}\n", file);
    int written = !ferror(file);
    return fclose(file) == 0 && written;
}

int main(int argc, char **argv) {
    char buf[1024];
    int length = billow_ios_vpn_version(buf, sizeof(buf));
    CHECK(length > 0 && buf[0] != 0, "version is reported");
    printf("version: %s\n", buf);

    length = billow_ios_vpn_stats(NULL, 0);
    CHECK(length > 0, "stats reports the required size");
    char *stats = calloc(1, (size_t)length + 1);
    if (stats != NULL) {
        int written = billow_ios_vpn_stats(stats, length + 1);
        CHECK(written > 0 && stats[0] == '{' && strstr(stats, "peakRssBytes") != NULL,
              "stats is a JSON object with peakRssBytes");
        printf("stats(before start): %s\n", stats);
        free(stats);
    }

    CHECK(billow_ios_vpn_selected() == -1, "selected is -1 before the host writes engine.json");
    CHECK(billow_ios_vpn_drain((uint8_t *)buf, 1, NULL) == -2, "drain rejects a null count");
    CHECK(billow_ios_vpn_write(NULL, 0) == -2, "write rejects an empty packet");

    // A start without config.yaml fails with the path in the message.
    char missing[] = "/tmp/billow-smoke-missing";
    mkdir(missing, 0700);
    char *home = strdup(missing);
    char *error = NULL;
    int rc = billow_ios_vpn_start(NULL, NULL, home, &error);
    CHECK(rc != 0 && error != NULL, "start fails without config.yaml");
    if (error != NULL) {
        printf("start error: %s\n", error);
        CHECK(strstr(error, "config.yaml") != NULL, "the error names config.yaml");
        billow_ios_vpn_free_error(error);
        error = NULL;
    }
    free(home);

    // A real configuration starts and relays one UDP datagram both ways.
    char template[] = "/tmp/billow-smoke-XXXXXX";
    char *dir = mkdtemp(template);
    CHECK(dir != NULL, "temp directory");
    if (dir == NULL) {
        return 1;
    }
    struct sockaddr_in probe;
    memset(&probe, 0, sizeof(probe));
    probe.sin_family = AF_INET;
    probe.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int probe_fd = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t probe_length = sizeof(probe);
    uint16_t mixed_port = 0;
    if (probe_fd >= 0 && bind(probe_fd, (struct sockaddr *)&probe, sizeof(probe)) == 0 &&
        getsockname(probe_fd, (struct sockaddr *)&probe, &probe_length) == 0) {
        mixed_port = ntohs(probe.sin_port);
    }
    if (probe_fd >= 0) {
        close(probe_fd);
    }
    uint16_t anytls_port = argc > 2 ? (uint16_t)atoi(argv[2]) : 0;
    CHECK(write_config(dir, mixed_port, anytls_port, 0, 0), "config.yaml written");

    rust_tunnel_port_t port;
    port.start = NULL;
    port.write = on_write;
    port.stop = NULL;
    billow_ios_vpn_set_home(dir);
    home = strdup(dir);
    rc = billow_ios_vpn_start_batch(on_write_batch, (void *)1, home, &error);
    CHECK(rc == 0, "start with a real configuration");
    if (rc != 0) {
        printf("start failed: %s\n", error != NULL ? error : "(no error)");
        if (error != NULL) {
            billow_ios_vpn_free_error(error);
            error = NULL;
        }
        free(home);
        return 1;
    }

    CHECK(billow_ios_vpn_ipv6_enabled() == 1, "IPv6 is enabled by default");
    uint16_t echo_port = argc > 1 ? (uint16_t)atoi(argv[1]) : 0;
    uint8_t packet[256];
    uint8_t target[4] = {127, 0, 0, 1};
    if (echo_port != 0) {
        size_t packet_length = build_udp(packet, target, 51000, echo_port,
                                         (const uint8_t *)"billow-tunnel", 13);
        emitted = 0;
        last_length = 0;
        CHECK(billow_ios_vpn_write(packet, (uint32_t)packet_length) == 0,
              "device packet accepted");
        for (int attempt = 0; attempt < 200 && emitted == 0; attempt++) {
            usleep(10000);
        }
        CHECK(emitted > 0, "the UDP reply came back through port->write");
        if (emitted > 0 && last_length >= 28 && last_packet[9] == 17) {
            uint16_t reply_length = (uint16_t)((last_packet[24] << 8) | last_packet[25]);
            CHECK(reply_length == 8 + 13 &&
                      memcmp(last_packet + 28, "billow-tunnel", 13) == 0,
                  "the reply carries the echoed payload");
            CHECK(last_packet[22] == (uint8_t)(51000 >> 8) &&
                      last_packet[23] == (uint8_t)51000,
                  "the reply is addressed to the device port");
        } else {
            CHECK(0, "the reply is a UDP packet");
        }
        billow_ios_vpn_network_changed();
        packet_length = build_udp(packet, target, 51000, echo_port, (const uint8_t *)"roamed", 6);
        struct input_batch batch = {packet, (uint32_t)packet_length};
        emitted = 0;
        CHECK(billow_ios_vpn_write_batch(&batch, visit_batch) == 0, "packet batch accepted after path reset");
        for (int attempt = 0; attempt < 200 && emitted == 0; attempt++) { usleep(10000); }
        CHECK(emitted > 0 && last_length == 34 && memcmp(last_packet + 28, "roamed", 6) == 0,
              "fresh UDP association replies to the same device flow after handover");
    }

    length = billow_ios_vpn_stats(NULL, 0);
    stats = calloc(1, (size_t)length + 1);
    if (stats != NULL && length > 0) {
        billow_ios_vpn_stats(stats, length + 1);
        printf("stats(running): %s\n", stats);
        CHECK(strstr(stats, "\"running\":true") != NULL, "stats reports a running tunnel");
        CHECK(strstr(stats, "\"inPackets\":") != NULL, "stats carries the packet counters");
        if (echo_port != 0) {
            CHECK(strstr(stats, "\"uploadTotal\":19,") != NULL &&
                      strstr(stats, "\"downloadTotal\":19,") != NULL,
                  "stats counts forwarded UDP payload bytes across the path reset");
        }
        free(stats);
    }

    CHECK(write_config(dir, mixed_port, anytls_port, 1, 0), "can update the IPv6 setting");
    rc = billow_ios_vpn_reload(&error);
    CHECK(rc == 0, "reload succeeds");
    CHECK(billow_ios_vpn_ipv6_enabled() == 0, "the provider sees the reloaded IPv6 setting");
    if (rc != 0 && error != NULL) {
        printf("reload error: %s\n", error);
        billow_ios_vpn_free_error(error);
        error = NULL;
    }

    int invalid_written = write_config(dir, mixed_port, anytls_port, 0, 1);
    CHECK(invalid_written, "can write an invalid replacement");
    if (invalid_written) {
        rc = billow_ios_vpn_reload(&error);
        CHECK(rc != 0 && error != NULL && strstr(error, "duplicate proxy name") != NULL,
              "replacement with duplicate nodes is rejected");
        billow_ios_vpn_free_error(error);
        error = NULL;
        CHECK(billow_ios_vpn_ipv6_enabled() == 0, "invalid replacement preserves IPv6 policy");
        char current[2048];
        int written = billow_ios_vpn_stats(current, sizeof(current));
        CHECK(written > 0 && written < sizeof(current) &&
                  strstr(current, "\"generation\":1") != NULL,
              "invalid replacement preserves the running generation");
        CHECK(write_config(dir, mixed_port, anytls_port, 1, 0), "can restore the valid configuration file");
        if (echo_port != 0) {
            size_t packet_length = build_udp(packet, target, 51000, echo_port, (const uint8_t *)"kept", 4);
            emitted = 0;
            CHECK(billow_ios_vpn_write(packet, (uint32_t)packet_length) == 0, "packet accepted after rejected reload");
            for (int attempt = 0; attempt < 200 && emitted == 0; attempt++) { usleep(10000); }
            CHECK(emitted > 0 && last_length == 32 && memcmp(last_packet + 28, "kept", 4) == 0,
                  "the retained configuration still routes UDP");
        }
    }

    billow_ios_vpn_stop();
    CHECK(billow_ios_vpn_drain((uint8_t *)buf, 1, &(uint32_t){0}) == -1,
          "drain returns -1 after stop");

    // Start/stop can run again (the extension restarts on network changes).
    rc = billow_ios_vpn_start(&port, (void *)1, home, &error);
    CHECK(rc == 0, "restart after stop");
    if (rc != 0 && error != NULL) {
        printf("restart failed: %s\n", error);
        billow_ios_vpn_free_error(error);
        error = NULL;
    }
    billow_ios_vpn_stop();

    free(home);
    // Keep the directory: the case is inspected on failure by the runner.
    printf("%s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
