#import <NetworkExtension/NetworkExtension.h>

typedef int64_t (*PacketSmokeWrite)(NEPacketTunnelFlow *_Nonnull,
                                   const void *_Nonnull, uint32_t);
bool packet_smoke_run(PacketSmokeWrite _Nonnull write_packet);
