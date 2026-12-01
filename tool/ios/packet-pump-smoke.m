#import "packet-pump-smoke.h"
#import <objc/runtime.h>
#include <pthread.h>

static unsigned pending_packets;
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
    NSData *packet = [[[packets objectAtIndex:0] retain] autorelease];
    PacketMarker *marker = [[PacketMarker alloc] init];
    ++pending_packets;
    objc_setAssociatedObject(packet, &packet_marker, marker, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [marker release];
    return packet.length == 1400 && protocols.firstObject.intValue == AF_INET;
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
        uint8_t packet[1400] = {0x45};
        for (unsigned i = 0; i < 100; ++i) {
            if (work->write_packet(flow, packet, sizeof(packet)) != 0 || pending_packets != 0) {
                return NULL;
            }
        }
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
