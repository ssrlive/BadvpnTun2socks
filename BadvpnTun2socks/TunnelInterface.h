//
//  TunnelInterface.h
//

#import <Foundation/Foundation.h>

#import <NetworkExtension/NetworkExtension.h>

#define TunnelMTU 1600
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSString *_Nonnull const kTun2SocksStoppedNotification NS_SWIFT_NAME(tun2SocksStopped);

@interface TunnelInterface : NSObject
+ (instancetype)sharedInterface NS_SWIFT_NAME(shared());
- (instancetype)init NS_UNAVAILABLE;
- (nullable NSError *)startTun2Socks:(NSString *)serverAddress
                          serverPort:(int)serverPort
                withPacketTunnelFlow:(NEPacketTunnelFlow *)packetFlow
    NS_SWIFT_NAME(start(serverAddress:serverPort:packetTunnelFlow:));
- (void)stopTun2Socks NS_SWIFT_NAME(stop());
@end
NS_ASSUME_NONNULL_END
