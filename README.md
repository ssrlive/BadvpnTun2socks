BadvpnTun2socks for iOS Xcode project

## usage

- Include the header file in your project

```objc
#import <BadvpnTun2socks/TunnelInterface.h>
```

- In method `startTunnelWithOptions:completionHandler:` of your `NEPacketTunnelProvider` subclass,
  start the tunnel interface

```objc
    NSError* error2 = [[TunnelInterface sharedInterface]
        startTun2Socks:@"127.0.0.1"
        serverPort:(int)self->_s5_port
        withPacketTunnelFlow:self.packetFlow];
    if (error2) {
        completionHandler(error2);
        return;
    }
```

- In method `stopTunnelWithReason:completionHandler:` of your `NEPacketTunnelProvider` subclass, stop the tunnel interface

```objc
    [[TunnelInterface sharedInterface] stopTun2Socks];
```

## Swift usage

```swift
import BadvpnTun2socks
import NetworkExtension

let interface = TunnelInterface.shared()
if let error = interface.start(
    serverAddress: "127.0.0.1",
    serverPort: Int32(socksServerPort),
    packetTunnelFlow: packetFlow
) {
    print(error.localizedDescription)
}

interface.stop()

NotificationCenter.default.addObserver(
    forName: Notification.Name(tun2SocksStopped),
    object: nil,
    queue: .main
) { _ in
    // The tun2socks engine stopped.
}
```
