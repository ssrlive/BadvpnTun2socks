//
//  TunnelInterface.m
//

#import "TunnelInterface.h"
#import "GCDAsyncUdpSocket.h"
#import "ipv4/lwip/ip4.h"
#import "ipv6/lwip/ip6.h"
#import "lwip/inet_chksum.h"
#import "lwip/ip6_addr.h"
#import "lwip/ip.h"
#import "lwip/udp.h"
#import "tun2socks/tun2socks.h"
#import <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <netinet/in.h>

#define kTunnelInterfaceErrorDomain [NSString stringWithFormat:@"%@.TunnelInterface", [[NSBundle mainBundle] bundleIdentifier]]
NSString *const kTun2SocksStoppedNotification = @"kTun2SocksStoppedNotification";

@interface TunnelUdpSession : NSObject
@property (nonatomic, copy) NSString *key;
@property (nonatomic) GCDAsyncUdpSocket *socket;
@property (nonatomic) uint32_t sourceIp;
@property (nonatomic) uint16_t sourcePort;
@property (nonatomic) uint32_t destinationIp;
@property (nonatomic) uint16_t destinationPort;
@property (nonatomic) NSUInteger activityGeneration;
@property (nonatomic) BOOL isIPv6;
@property (nonatomic, copy) NSData *sourceAddress;
@property (nonatomic, copy) NSData *destinationAddress;
@end

@implementation TunnelUdpSession
@end

@interface TunnelInterface () <GCDAsyncUdpSocketDelegate>
@end

@implementation TunnelInterface {
    NEPacketTunnelFlow* _tunnelPacketFlow;
    NSMutableDictionary<NSString*, TunnelUdpSession*>* _udpSessions;
    NSMapTable<GCDAsyncUdpSocket*, TunnelUdpSession*>* _udpSessionBySocket;
    dispatch_queue_t _udpQueue;
    dispatch_queue_t _tunnelQueue;
    dispatch_queue_t _pipeQueue;
    NSMutableArray<NSData*>* _tcpFrames;
    NSUInteger _tcpFrameOffset;
    BOOL _tcpWriteInProgress;
    int _readFd;
    int _writeFd;
    BOOL _isRunning;
    BOOL _isStarting;
    BOOL _isStopping;
    BOOL _tunnelStarted;
}

+ (TunnelInterface*)sharedInterface {
    static dispatch_once_t onceToken;
    static TunnelInterface* interface;
    dispatch_once(&onceToken, ^{ interface = [TunnelInterface new]; });
    return interface;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _udpSessions = [NSMutableDictionary dictionary];
        _udpSessionBySocket = [NSMapTable strongToStrongObjectsMapTable];
        _udpQueue = dispatch_queue_create("tunnel.udp", DISPATCH_QUEUE_SERIAL);
        _tunnelQueue = dispatch_queue_create("tunnel.tun2socks", DISPATCH_QUEUE_SERIAL);
        _pipeQueue = dispatch_queue_create("tunnel.pipe", DISPATCH_QUEUE_SERIAL);
        _tcpFrames = [NSMutableArray array];

        int fds[2] = { -1, -1 };
        if (pipe(fds) != 0) {
            fds[0] = -1;
            fds[1] = -1;
        } else {
            fcntl(fds[0], F_SETFD, FD_CLOEXEC);
            fcntl(fds[1], F_SETFD, FD_CLOEXEC);
            fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
            fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);
        }
        _readFd = fds[0];
        _writeFd = fds[1];
    }
    return self;
}

- (void)dealloc {
    if (_readFd >= 0) {
        close(_readFd);
    }
    if (_writeFd >= 0) {
        close(_writeFd);
    }
}

- (NSError*)startTun2Socks:(NSString*)serverAddress serverPort:(int)serverPort withPacketTunnelFlow:(NEPacketTunnelFlow*)packetFlow {
    if (packetFlow == nil || serverPort <= 0 || serverPort > 65535) {
        NSDictionary* info = @{ NSLocalizedDescriptionKey : @"TunnelFlow can't be nil and serverPort must be in the range 1-65535." };
        return [NSError errorWithDomain:kTunnelInterfaceErrorDomain code:1 userInfo:info];
    }
    NSString* normalizedAddress =
        [[serverAddress stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] copy];
    if (normalizedAddress.length == 0) {
        NSDictionary* info = @{ NSLocalizedDescriptionKey : @"SOCKS server address can't be nil or empty." };
        return [NSError errorWithDomain:kTunnelInterfaceErrorDomain code:1 userInfo:info];
    }
    if ([normalizedAddress lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 1000) {
        NSDictionary* info = @{ NSLocalizedDescriptionKey : @"SOCKS server address is too long." };
        return [NSError errorWithDomain:kTunnelInterfaceErrorDomain code:1 userInfo:info];
    }

    @synchronized(self) {
        if (_isRunning || _isStopping) {
            return [NSError errorWithDomain:kTunnelInterfaceErrorDomain code:2 userInfo:@{
                NSLocalizedDescriptionKey : @"Tunnel is already running or stopping."
            }];
        }
        if (_readFd < 0 || _writeFd < 0) {
            return [NSError errorWithDomain:kTunnelInterfaceErrorDomain code:3 userInfo:@{
                NSLocalizedDescriptionKey : @"Could not create the packet transport pipe."
            }];
        }
        _tunnelPacketFlow = packetFlow;
        _isRunning = YES;
        _isStarting = YES;
        _isStopping = NO;
        _tunnelStarted = NO;
    }

    dispatch_async(_tunnelQueue, ^{ [self _startTun2Socks:normalizedAddress serverPort:serverPort]; });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
        dispatch_get_main_queue(), ^{ [self processPackets]; });
    return nil;
}

- (void)stopTun2Socks {
    BOOL shouldStopTunnel;
    @synchronized(self) {
        if (!_isRunning && !_isStarting && !_tunnelStarted) {
            return;
        }
        if (_isStopping) {
            return;
        }
        _isStopping = YES;
        _isRunning = NO;
        shouldStopTunnel = _tunnelStarted;
        _tunnelStarted = NO;
    }

    dispatch_async(_udpQueue, ^{
        for (GCDAsyncUdpSocket* socket in self->_udpSessionBySocket) {
            [socket close];
        }
        [self->_udpSessions removeAllObjects];
        [self->_udpSessionBySocket removeAllObjects];
    });
    dispatch_async(_pipeQueue, ^{
        [self->_tcpFrames removeAllObjects];
        self->_tcpFrameOffset = 0;
        self->_tcpWriteInProgress = NO;
    });

    if (shouldStopTunnel) {
        stop_tun2socks();
        if (_writeFd >= 0) {
            uint8_t wakeup[2] = { 0, 0 };
            (void)write(_writeFd, wakeup, sizeof(wakeup));
        }
    }
}

- (void)writePacket:(NSData*)packet {
    if (packet.length == 0) {
        return;
    }
    @synchronized(self) {
        if (!_isRunning) {
            return;
        }
    }
    __weak typeof(self) weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        @synchronized(strongSelf) {
            if (!strongSelf->_isRunning) {
                return;
            }
        }
        const uint8_t* bytes = (const uint8_t*)packet.bytes;
        sa_family_t protocol = packet.length > 0 && (bytes[0] >> 4) == 6 ? AF_INET6 : AF_INET;
        [strongSelf->_tunnelPacketFlow writePackets:@[ packet ] withProtocols:@[ @(protocol) ]];
    });
}

- (BOOL)isIPv4PacketValid:(NSData*)packet {
    NSUInteger packetLength = packet.length;
    if (packetLength < IP_HLEN) {
        return NO;
    }
    const uint8_t* bytes = (const uint8_t*)packet.bytes;
    if ((bytes[0] >> 4) != 4) {
        return NO;
    }
    NSUInteger ihl = (bytes[0] & 0x0f) * 4;
    if (ihl < IP_HLEN || ihl > packetLength) {
        return NO;
    }
    uint16_t ipLength = (uint16_t)((bytes[2] << 8) | bytes[3]);
    return ipLength >= ihl && ipLength <= packetLength;
}

- (BOOL)isIPv6PacketValid:(NSData*)packet {
    if (packet.length < 40) {
        return NO;
    }
    const uint8_t* bytes = (const uint8_t*)packet.bytes;
    if ((bytes[0] >> 4) != 6) {
        return NO;
    }
    uint16_t payloadLength = (uint16_t)((bytes[4] << 8) | bytes[5]);
    return payloadLength + 40 <= packet.length;
}

- (void)processPackets {
    @synchronized(self) {
        if (!_isRunning) {
            return;
        }
    }
    __weak typeof(self) weakSelf = self;
    [_tunnelPacketFlow readPacketsWithCompletionHandler:^(NSArray<NSData*>* packets, NSArray<NSNumber*>* protocols) {
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        @synchronized(strongSelf) {
            if (!strongSelf->_isRunning) {
                return;
            }
        }
        for (NSData* packet in packets) {
            const uint8_t* data = (const uint8_t*)packet.bytes;
            if (packet.length > 0 && (data[0] >> 4) == 4) {
                if (![strongSelf isIPv4PacketValid:packet]) {
                    continue;
                }
                uint8_t proto = data[9];
                if (proto == IP_PROTO_UDP) {
                    [strongSelf handleUdpPacket:packet];
                } else if (proto == IP_PROTO_TCP) {
                    [strongSelf handleTcpPacket:packet];
                }
            } else if (packet.length > 0 && (data[0] >> 4) == 6) {
                if ([strongSelf isIPv6PacketValid:packet]) {
                    uint8_t nextHeader = data[6];
                    if (nextHeader == IP6_NEXTH_UDP) {
                        [strongSelf handleUdpPacket:packet];
                    } else if (nextHeader == IP6_NEXTH_TCP) {
                        [strongSelf handleTcpPacket:packet];
                    } else {
                        // Fragment headers, IPv6 extension headers, and ICMPv6
                        // must enter lwIP so it can reassemble or process them.
                        [strongSelf handleTcpPacket:packet];
                    }
                }
            }
        }
        [strongSelf processPackets];
    }];
}

void _write_tunnel(uint8_t* data, int data_len, void* ctx) {
    if (data_len < 0) {
        return;
    }
    __typeof(TunnelInterface)* selfInCb = (__bridge __typeof(TunnelInterface)*)ctx;
    [selfInCb writePacket:[NSData dataWithBytes:data length:(NSUInteger)data_len]];
}

- (void)_startTun2Socks:(NSString*)socksServerAddress serverPort:(int)socksServerPort {
    NSString* address = socksServerAddress;
    if ([address hasPrefix:@"["] && [address hasSuffix:@"]"] && address.length >= 2) {
        address = [address substringWithRange:NSMakeRange(1, address.length - 2)];
    }
    const char* host = address.UTF8String;
    if (!host) {
        @synchronized(self) {
            _tunnelStarted = NO;
            _isStarting = NO;
            _isRunning = NO;
            _isStopping = NO;
        }
        [[NSNotificationCenter defaultCenter] postNotificationName:kTun2SocksStoppedNotification object:nil];
        return;
    }
    BOOL isIPv6 = [address containsString:@":"];
    char socks_server[1058];
    if (isIPv6) {
        snprintf(socks_server, sizeof(socks_server), "[%s]:%d", host, socksServerPort);
    } else {
        snprintf(socks_server, sizeof(socks_server), "%s:%d", host, socksServerPort);
    }
#if TCP_DATA_LOG_ENABLE
    char* log_lvel = "debug";
#else
    char* log_lvel = "none";
#endif
    char* argv[] = { "tun2socks", "--netif-ipaddr", "192.0.2.4", "--netif-netmask", "255.255.255.0",
        "--netif-ip6addr", "2001:db8::1", "--loglevel", log_lvel, "--socks-server-addr", socks_server };

    @synchronized(self) {
        if (_isStopping) {
            _isStarting = NO;
            _isRunning = NO;
            _isStopping = NO;
            return;
        }
        _tunnelStarted = YES;
    }
    tun2socks_main(sizeof(argv) / sizeof(argv[0]), argv, _readFd, TunnelMTU, _write_tunnel, (__bridge void*)(self));

    @synchronized(self) {
        _tunnelStarted = NO;
        _isStarting = NO;
        _isRunning = NO;
        _isStopping = NO;
    }
    [[NSNotificationCenter defaultCenter] postNotificationName:kTun2SocksStoppedNotification object:nil];
}

- (void)handleTcpPacket:(NSData*)packet {
    if (packet.length > TunnelMTU) {
        return;
    }
    NSUInteger frameLength = packet.length + 2;
    uint8_t* message = malloc(frameLength);
    if (!message) {
        return;
    }
    message[0] = (uint8_t)(packet.length / 256);
    message[1] = (uint8_t)(packet.length % 256);
    memcpy(message + 2, packet.bytes, packet.length);

    NSData* frame = [NSData dataWithBytesNoCopy:message length:frameLength freeWhenDone:YES];
    __weak typeof(self) weakSelf = self;
    dispatch_async(_pipeQueue, ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        @synchronized(strongSelf) {
            if (!strongSelf->_isRunning) {
                return;
            }
        }
        [strongSelf->_tcpFrames addObject:frame];
        [strongSelf drainTcpFrames];
    });
}

- (void)drainTcpFrames {
    if (_tcpWriteInProgress) {
        return;
    }
    if (_tcpFrames.count == 0) {
        _tcpFrameOffset = 0;
        return;
    }

    _tcpWriteInProgress = YES;
    __weak typeof(self) weakSelf = self;
    dispatch_async(_pipeQueue, ^{
        __strong typeof(self) strongSelf = weakSelf;
        if (!strongSelf) {
            return;
        }
        [strongSelf writeNextTcpBytes];
    });
}

- (void)writeNextTcpBytes {
    __weak typeof(self) weakSelf = self;
    __strong typeof(self) strongSelf = weakSelf;
    @synchronized(strongSelf) {
        if (!strongSelf->_isRunning || strongSelf->_writeFd < 0) {
            [strongSelf->_tcpFrames removeAllObjects];
            strongSelf->_tcpFrameOffset = 0;
            strongSelf->_tcpWriteInProgress = NO;
            return;
        }
    }

    while (_tcpFrames.count > 0) {
        NSData* frame = _tcpFrames.firstObject;
        const uint8_t* bytes = (const uint8_t*)frame.bytes;
        ssize_t written = write(_writeFd, bytes + _tcpFrameOffset, frame.length - _tcpFrameOffset);
        if (written > 0) {
            _tcpFrameOffset += (NSUInteger)written;
            if (_tcpFrameOffset == frame.length) {
                [_tcpFrames removeObjectAtIndex:0];
                _tcpFrameOffset = 0;
                continue;
            }
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written == 0 || (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_MSEC)),
                _pipeQueue, ^{
                    [strongSelf writeNextTcpBytes];
                });
            return;
        }
        [_tcpFrames removeAllObjects];
        _tcpFrameOffset = 0;
        _tcpWriteInProgress = NO;
        [strongSelf stopTun2Socks];
        return;
    }
    _tcpWriteInProgress = NO;
    _tcpFrameOffset = 0;
}

- (NSString*)udpSessionKeyForSourceIp:(uint32_t)sourceIp sourcePort:(uint16_t)sourcePort
                          destinationIp:(uint32_t)destinationIp destinationPort:(uint16_t)destinationPort {
    return [NSString stringWithFormat:@"%u:%u:%u:%u", sourceIp, sourcePort, destinationIp, destinationPort];
}

- (NSString*)udpSessionKeyForIPv6Source:(NSData*)source sourcePort:(uint16_t)sourcePort
                         destination:(NSData*)destination destinationPort:(uint16_t)destinationPort {
    return [NSString stringWithFormat:@"v6:%@:%u:%@:%u",
            [source base64EncodedStringWithOptions:0], sourcePort,
            [destination base64EncodedStringWithOptions:0], destinationPort];
}

- (void)handleIPv6UdpPacket:(NSData*)packet {
    if (packet.length < 48) {
        return;
    }
    const uint8_t* bytes = (const uint8_t*)packet.bytes;
    if (bytes[6] == IP6_NEXTH_FRAGMENT) {
        [self handleTcpPacket:packet];
        return;
    }
    if (bytes[6] != IP6_NEXTH_UDP) {
        return;
    }

    uint16_t payloadLength = (uint16_t)((bytes[4] << 8) | bytes[5]);
    if (payloadLength < sizeof(struct udp_hdr) || 40 + payloadLength != packet.length) {
        return;
    }

    const struct udp_hdr* udpHeader = (const struct udp_hdr*)(bytes + 40);
    uint16_t udpLength = ntohs(udpHeader->len);
    if (udpLength < sizeof(struct udp_hdr) || udpLength > payloadLength) {
        return;
    }

    ip6_addr_t sourceAddressForChecksum;
    ip6_addr_t destinationAddressForChecksum;
    memcpy(&sourceAddressForChecksum, bytes + 8, 16);
    memcpy(&destinationAddressForChecksum, bytes + 24, 16);
    struct pbuf* udpPbuf = pbuf_alloc(PBUF_RAW, udpLength, PBUF_RAM);
    if (!udpPbuf) {
        return;
    }
    if (pbuf_take(udpPbuf, (const void*)(bytes + 40), udpLength) != ERR_OK ||
        ip6_chksum_pseudo(udpPbuf, IP6_NEXTH_UDP, udpLength,
                          &sourceAddressForChecksum, &destinationAddressForChecksum) != 0) {
        pbuf_free(udpPbuf);
        return;
    }
    pbuf_free(udpPbuf);

    NSData* sourceAddress = [NSData dataWithBytes:bytes + 8 length:16];
    NSData* destinationAddress = [NSData dataWithBytes:bytes + 24 length:16];
    uint16_t sourcePort = ntohs(udpHeader->src);
    uint16_t destinationPort = ntohs(udpHeader->dest);
    NSData* outData = [NSData dataWithBytes:bytes + 40 + sizeof(struct udp_hdr)
                                     length:udpLength - sizeof(struct udp_hdr)];
    NSString* key = [self udpSessionKeyForIPv6Source:sourceAddress sourcePort:sourcePort
                                          destination:destinationAddress destinationPort:destinationPort];

    dispatch_async(_udpQueue, ^{
        TunnelUdpSession* session = self->_udpSessions[key];
        if (!session) {
            GCDAsyncUdpSocket* socket =
                [[GCDAsyncUdpSocket alloc] initWithDelegate:self delegateQueue:self->_udpQueue];
            NSError* bindError = nil;
            if (![socket bindToPort:0 error:&bindError] ||
                ![socket beginReceiving:&bindError]) {
                return;
            }
            session = [TunnelUdpSession new];
            session.key = key;
            session.socket = socket;
            session.isIPv6 = YES;
            session.sourceAddress = sourceAddress;
            session.destinationAddress = destinationAddress;
            session.sourcePort = sourcePort;
            session.destinationPort = destinationPort;
            session.activityGeneration = 0;
            self->_udpSessions[key] = session;
            [self->_udpSessionBySocket setObject:session forKey:socket];
        }

        [self renewUdpSession:session socket:session.socket];
        char destinationHost[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, destinationAddress.bytes, destinationHost, sizeof(destinationHost))) {
            return;
        }
        [session.socket sendData:outData toHost:[NSString stringWithUTF8String:destinationHost]
                            port:destinationPort withTimeout:30 tag:0];
    });
}

- (void)renewUdpSession:(TunnelUdpSession*)session socket:(GCDAsyncUdpSocket*)socket {
    session.activityGeneration++;
    NSUInteger generation = session.activityGeneration;
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)),
        _udpQueue, ^{
            __strong typeof(self) strongSelf = weakSelf;
            if (!strongSelf) {
                return;
            }
            TunnelUdpSession* current = [strongSelf->_udpSessionBySocket objectForKey:socket];
            if (current == session && current.activityGeneration == generation) {
                [socket close];
                [strongSelf->_udpSessionBySocket removeObjectForKey:socket];
                [strongSelf->_udpSessions removeObjectForKey:session.key];
            }
        });
}

- (void)handleUdpPacket:(NSData*)packet {
    if (packet.length >= 40) {
        const uint8_t* firstBytes = (const uint8_t*)packet.bytes;
        if ((firstBytes[0] >> 4) == 6) {
            [self handleIPv6UdpPacket:packet];
            return;
        }
    }
    if (packet.length < IP_HLEN + sizeof(struct udp_hdr)) {
        return;
    }
    const uint8_t* bytes = (const uint8_t*)packet.bytes;
    const struct ip_hdr* iphdr = (const struct ip_hdr*)bytes;
    NSUInteger ipHeaderLength = (bytes[0] & 0x0f) * 4;
    uint16_t ipLength = (uint16_t)((bytes[2] << 8) | bytes[3]);
    uint16_t fragmentField = (uint16_t)((bytes[6] << 8) | bytes[7]);
    BOOL hasFragment = (fragmentField & 0x2000) != 0 || (fragmentField & 0x1fff) != 0;
    if (hasFragment) {
        [self handleTcpPacket:packet];
        return;
    }
    if (ipLength > packet.length || ipHeaderLength + sizeof(struct udp_hdr) > ipLength) {
        return;
    }
    const struct udp_hdr* udphdr = (const struct udp_hdr*)(bytes + ipHeaderLength);
    NSUInteger udpLength = ntohs(udphdr->len);
    if (udpLength < sizeof(struct udp_hdr) || ipHeaderLength + udpLength != ipLength) {
        return;
    }

    const uint8_t* payload = bytes + ipHeaderLength + sizeof(struct udp_hdr);
    NSUInteger payloadLength = udpLength - sizeof(struct udp_hdr);
    NSData* outData = [NSData dataWithBytes:payload length:payloadLength];

    uint32_t destinationIp = iphdr->dest.addr;
    uint16_t destinationPort = ntohs(udphdr->dest);
    uint32_t sourceIp = iphdr->src.addr;
    uint16_t sourcePort = ntohs(udphdr->src);
    NSString* key = [self udpSessionKeyForSourceIp:sourceIp sourcePort:sourcePort
                                     destinationIp:destinationIp destinationPort:destinationPort];

    dispatch_async(_udpQueue, ^{
        TunnelUdpSession* session = self->_udpSessions[key];
        if (!session) {
            GCDAsyncUdpSocket* socket =
                [[GCDAsyncUdpSocket alloc] initWithDelegate:self delegateQueue:self->_udpQueue];
            NSError* bindError = nil;
            if (![socket bindToPort:0 error:&bindError] ||
                ![socket beginReceiving:&bindError]) {
                return;
            }
            session = [TunnelUdpSession new];
            session.key = key;
            session.socket = socket;
            session.sourceIp = sourceIp;
            session.sourcePort = sourcePort;
            session.destinationIp = destinationIp;
            session.destinationPort = destinationPort;
            self->_udpSessions[key] = session;
            [self->_udpSessionBySocket setObject:session forKey:socket];
        }

        [self renewUdpSession:session socket:session.socket];
        char address[INET_ADDRSTRLEN];
        struct in_addr destinationAddress;
        destinationAddress.s_addr = destinationIp;
        if (!inet_ntop(AF_INET, &destinationAddress, address, sizeof(address))) {
            return;
        }
        [session.socket sendData:outData toHost:[NSString stringWithUTF8String:address]
                            port:destinationPort withTimeout:30 tag:0];
    });
}

- (void)udpSocket:(GCDAsyncUdpSocket*)sock
       didReceiveData:(NSData*)data
          fromAddress:(NSData*)address
    withFilterContext:(id)filterContext {
    if (data.length > UINT16_MAX - IP_HLEN - sizeof(struct udp_hdr)) {
        return;
    }
    const struct sockaddr* socketAddress = (const struct sockaddr*)address.bytes;
    if (socketAddress->sa_family == AF_INET6) {
        if (address.length < sizeof(struct sockaddr_in6)) {
            return;
        }
        const struct sockaddr_in6* ipv6Address = (const struct sockaddr_in6*)address.bytes;
        TunnelUdpSession* session = [_udpSessionBySocket objectForKey:sock];
        if (!session || !session.isIPv6) {
            return;
        }
        [self renewUdpSession:session socket:sock];

        NSData* destinationAddress = [NSData dataWithBytes:&ipv6Address->sin6_addr length:16];
        if (![destinationAddress isEqualToData:session.destinationAddress]) {
            return;
        }
        uint16_t destinationPort = ntohs(ipv6Address->sin6_port);
        if (destinationPort != session.destinationPort) {
            return;
        }

        if (data.length > UINT16_MAX - 40 - sizeof(struct udp_hdr)) {
            return;
        }
        NSUInteger udpLength = sizeof(struct udp_hdr) + data.length;
        NSUInteger totalLength = 40 + udpLength;

        uint8_t* packetData = malloc(totalLength);
        if (!packetData) {
            return;
        }
        memset(packetData, 0, totalLength);
        packetData[0] = 0x60;
        packetData[4] = (uint8_t)(udpLength >> 8);
        packetData[5] = (uint8_t)(udpLength & 0xff);
        packetData[6] = IP6_NEXTH_UDP;
        packetData[7] = 64;
        memcpy(packetData + 8, session.destinationAddress.bytes, 16);
        memcpy(packetData + 24, session.sourceAddress.bytes, 16);

        struct udp_hdr* udpHeader = (struct udp_hdr*)(packetData + 40);
        udpHeader->src = htons(destinationPort);
        udpHeader->dest = htons(session.sourcePort);
        udpHeader->len = htons((uint16_t)udpLength);
        udpHeader->chksum = 0;
        memcpy(packetData + 48, data.bytes, data.length);

        ip6_addr_t source;
        ip6_addr_t destination;
        memcpy(&source, session.destinationAddress.bytes, 16);
        memcpy(&destination, session.sourceAddress.bytes, 16);
        struct pbuf* udpPbuf = pbuf_alloc(PBUF_RAW, (u16_t)udpLength, PBUF_RAM);
        if (!udpPbuf) {
            free(packetData);
            return;
        }
        if (pbuf_take(udpPbuf, udpHeader, (u16_t)udpLength) != ERR_OK) {
            pbuf_free(udpPbuf);
            free(packetData);
            return;
        }
        udpHeader = (struct udp_hdr*)udpPbuf->payload;
        udpHeader->chksum = ip6_chksum_pseudo(udpPbuf, IP6_NEXTH_UDP,
                                              (u16_t)udpLength, &source, &destination);
        memcpy(packetData + 40, udpPbuf->payload, udpLength);

        NSData* outData = [NSData dataWithBytes:packetData length:totalLength];
        pbuf_free(udpPbuf);
        free(packetData);
        [self writePacket:outData];
        return;
    }
    if (socketAddress->sa_family != AF_INET) {
        return;
    }
    const struct sockaddr_in* ipv4Address = (const struct sockaddr_in*)address.bytes;
    TunnelUdpSession* session = [_udpSessionBySocket objectForKey:sock];
    if (!session) {
        return;
    }
    [self renewUdpSession:session socket:sock];

    uint32_t destinationIp = ipv4Address->sin_addr.s_addr;
    uint16_t destinationPort = ntohs(ipv4Address->sin_port);
    if (destinationIp != session.destinationIp || destinationPort != session.destinationPort) {
        return;
    }

    NSUInteger udpLength = sizeof(struct udp_hdr) + data.length;
    NSUInteger totalLength = IP_HLEN + udpLength;
    if (totalLength > UINT16_MAX) {
        return;
    }

    ip_addr_p_t destination = { destinationIp };
    ip_addr_p_t source = { session.sourceIp };
    struct ip_hdr* iphdr = generateNewIpHeader(IP_PROTO_UDP, destination, source, (uint16_t)totalLength);
    if (!iphdr) {
        return;
    }

    struct udp_hdr udphdr;
    udphdr.src = htons(destinationPort);
    udphdr.dest = htons(session.sourcePort);
    udphdr.len = htons((uint16_t)udpLength);
    udphdr.chksum = 0;

    uint8_t* udpData = malloc(udpLength);
    if (!udpData) {
        free(iphdr);
        return;
    }
    memcpy(udpData, &udphdr, sizeof(udphdr));
    memcpy(udpData + sizeof(udphdr), data.bytes, data.length);

    ip_addr_t pseudoDestination = { destinationIp };
    ip_addr_t pseudoSource = { session.sourceIp };
    struct pbuf* pUdp = pbuf_alloc(PBUF_TRANSPORT, (u16_t)udpLength, PBUF_RAM);
    if (!pUdp) {
        free(udpData);
        free(iphdr);
        return;
    }
    if (pbuf_take(pUdp, udpData, (u16_t)udpLength) != ERR_OK) {
        pbuf_free(pUdp);
        free(udpData);
        free(iphdr);
        return;
    }
    struct udp_hdr* checksumHeader = (struct udp_hdr*)pUdp->payload;
    checksumHeader->chksum =
        inet_chksum_pseudo(pUdp, IP_PROTO_UDP, pUdp->len, &pseudoDestination, &pseudoSource);

    uint8_t* ipData = malloc(totalLength);
    if (!ipData) {
        pbuf_free(pUdp);
        free(udpData);
        free(iphdr);
        return;
    }
    memcpy(ipData, iphdr, IP_HLEN);
    memcpy(ipData + IP_HLEN, pUdp->payload, udpLength);
    NSData* outData = [NSData dataWithBytes:ipData length:totalLength];

    free(ipData);
    free(iphdr);
    free(udpData);
    pbuf_free(pUdp);
    [self writePacket:outData];
}

struct ip_hdr* generateNewIpHeader(u8_t proto, ip_addr_p_t src, ip_addr_p_t dest, uint16_t total_len) {
    struct ip_hdr* iphdr = malloc(sizeof(struct ip_hdr));
    if (!iphdr) {
        return NULL;
    }
    IPH_VHL_SET(iphdr, 4, IP_HLEN / 4);
    IPH_TOS_SET(iphdr, 0);
    IPH_LEN_SET(iphdr, htons(total_len));
    IPH_ID_SET(iphdr, 0);
    IPH_OFFSET_SET(iphdr, 0);
    IPH_TTL_SET(iphdr, 64);
    IPH_PROTO_SET(iphdr, proto);
    iphdr->src = src;
    iphdr->dest = dest;
    IPH_CHKSUM_SET(iphdr, 0);
    IPH_CHKSUM_SET(iphdr, inet_chksum(iphdr, IP_HLEN));
    return iphdr;
}

@end
