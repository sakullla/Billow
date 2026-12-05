#import "packet-pump-smoke.h"
#import <objc/runtime.h>
#include <pthread.h>

static unsigned pending_packets;
static unsigned write_calls;
static bool refuse_write;
static char packet_marker;

@interface PacketMarker : NSObject
@end

@implementation PacketMarker
- (void)dealloc {
    --pending_packets;
    [super dealloc];
}
@end

@interface PacketFlowStub : NEPacketTunnelFlow
@end

@implementation PacketFlowStub
- (BOOL)writePackets:(NSArray<NSData *> *)packets
       withProtocols:(NSArray<NSNumber *> *)protocols {
    // Model the bridged packet retained by NetworkExtension's autorelease call.
    ++write_calls;
    if (packets.count == 0 || packets.count != protocols.count) return NO;
    for (NSUInteger i = 0; i < packets.count; ++i) {
        NSData *packet = [[packets[i] retain] autorelease];
        PacketMarker *marker = [[PacketMarker alloc] init];
        ++pending_packets;
        objc_setAssociatedObject(packet, &packet_marker, marker, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [marker release];
        if (packet.length != 1400 - i) return NO;
        const uint8_t *bytes = packet.bytes;
        if (bytes[1] != i || [protocols[i] intValue] != (i % 2 ? AF_INET6 : AF_INET)) return NO;
    }
    return !refuse_write;
}
@end

struct Work {
    PacketSmokeWrite write_packet;
    bool passed;
};

static void *pump_packets(void *context) {
    struct Work *work = context;
    // A native tunnel thread may not pop its outer pool until shutdown.
    @autoreleasepool {
        PacketFlowStub *flow = [class_createInstance([PacketFlowStub class], 0) autorelease];
        uint8_t storage[32][1400] = {0};
        const void *packets[32];
        uint32_t lengths[32];
        for (uint32_t i = 0; i < 32; ++i) {
            storage[i][0] = i % 2 ? 0x60 : 0x45;
            storage[i][1] = i;
            packets[i] = storage[i];
            lengths[i] = 1400 - i;
        }
        for (unsigned i = 0; i < 100; ++i) {
            uint32_t count = i % 2 ? 1 : 32;
            if (work->write_packet(flow, packets, lengths, count) != 0 ||
                write_calls != i + 1 || pending_packets != 0) return NULL;
        }
        refuse_write = true;
        if (work->write_packet(flow, packets, lengths, 2) != -1 || write_calls != 101 || pending_packets) return NULL;
        refuse_write = false;
        storage[1][0] = 0xff;
        if (work->write_packet(flow, packets, lengths, 2) != -1 || write_calls != 101 || pending_packets) return NULL;
        work->passed = true;
    }
    return NULL;
}

bool packet_smoke_run(PacketSmokeWrite write_packet) {
    struct Work work = {write_packet, false};
    pthread_t thread;
    if (pthread_create(&thread, NULL, pump_packets, &work) != 0) {
        return false;
    }
    pthread_join(thread, NULL);
    return work.passed;
}
