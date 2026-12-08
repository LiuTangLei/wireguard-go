# Go Implementation of AmneziaWG

AmneziaWG is a contemporary version of the WireGuard protocol. It's a fork of WireGuard-Go and offers protection against detection by Deep Packet Inspection (DPI) systems. At the same time, it retains the simplified architecture and high performance of the original.

The precursor, WireGuard, is known for its efficiency but had issues with detection due to its distinctive packet signatures.
AmneziaWG addresses this problem by employing advanced obfuscation methods, allowing its traffic to blend seamlessly with regular internet traffic.
As a result, AmneziaWG maintains high performance while adding an extra layer of stealth, making it a superb choice for those seeking a fast and discreet VPN connection.

## Usage

Simply run:

```
$ amneziawg-go wg0
```

This will create an interface and fork into the background. To remove the interface, use the usual `ip link del wg0`, or if your system does not support removing interfaces directly, you may instead remove the control socket via `rm -f /var/run/amneziawg/wg0.sock`, which will result in amneziawg-go shutting down.

To run amneziawg-go without forking to the background, pass `-f` or `--foreground`:

```
$ amneziawg-go -f wg0
```
When an interface is running, you may use [`amneziawg-tools `](https://github.com/amnezia-vpn/amneziawg-tools) to configure it, as well as the usual `ip(8)` and `ifconfig(8)` commands.

To run with more logging you may set the environment variable `LOG_LEVEL=debug`.

## Platforms

### Linux

This will run on Linux; you should run amnezia-wg instead of using default linux kernel module.

### macOS

This runs on macOS using the utun driver. It does not yet support sticky sockets, and won't support fwmarks because of Darwin limitations. Since the utun driver cannot have arbitrary interface names, you must either use `utun[0-9]+` for an explicit interface name or `utun` to have the kernel select one for you. If you choose `utun` as the interface name, and the environment variable `WG_TUN_NAME_FILE` is defined, then the actual name of the interface chosen by the kernel is written to the file specified by that variable.
This runs on MacOS, you should use it from [amneziawg-apple](https://github.com/amnezia-vpn/amneziawg-apple)

### Windows

This runs on Windows, you should use it from [amneziawg-windows](https://github.com/amnezia-vpn/amneziawg-windows), which uses this as a module.


## Building

This requires an installation of the latest version of [Go](https://go.dev/).

```
$ git clone https://github.com/amnezia-vpn/amneziawg-go
$ cd amneziawg-go
$ make
```

## Configuration

### Data types and definitions

`client-side` means the param is not required to be the same on both server and client, while
`server-side` means the values must be the same on server and client.

`range,x`, where x is the underlying type of left and right
* Format: "a-b", or "a", or "(off)"
* Example: PersistentKeepalive = 22-30

> [!NOTE]
> If there is no value specified (for any param), AWG treats it as 0

### Header protection [AWG 3+]

Header protection is the mechanism of protecting low-entropy values of packets' headers. The idea is to apply fast encryption to the specific fields which WireGuard does use for authentication and its own encryption. The cipher uses `S1-S4` crypto padding as nonce for each incoming packet.

```
[Device]
+ HeaderProtectionKey: key,string - server-side # the key to be used in header protection
```

> [!TIP]
> Use `awg genkey` to generate header protection key

> [!IMPORTANT]
> Header protection requires `S1-S4` value to be 12 at least

### Content padding [AWG 3+]

```
[Device]
+ ContentPaddingAddition: uint32,range - client-side # the range to be used as a custom padding
```

> [!TIP]
> It's important to specify content padding on both sides. However, this is not strictly required and could be omitted.

### Random trailers and cookies [AWG 3.1+]

```
[Device]
+ RandomTrailers = bool # must match on both peers
+ DisableCookies = bool # local policy
```

`RandomTrailers` appends a random-length trailer to handshake messages and,
when `ContentPaddingAddition` is not configured, varies transport padding using
the observed UDP packet-size window. It defaults to `false`. Enable it only
after both peers have upgraded to AWG 3.1; older releases and peers where the
option is disabled reject the extended handshake length.

`DisableCookies` prevents the interface from sending WireGuard cookie replies.
It also defaults to `false`. Enabling it does not change normal packet formats,
but removes the cookie challenge response used by WireGuard while under load,
so use it only when that tradeoff is intentional.

The corresponding UAPI keys are `random_trailers` and `disable_cookies`.

### Timings [AWG 3+]

This param could be used to customize default Wireguard's timings

```
[Device]
+ RekeyAfterTime       = "uint32,range - client-side - seconds" # time, after which client tries to handshake
+ RekeyTimeout         = "uint32,range - client-side - seconds" # timeout, after which handshake is repeated
+ RejectAfterTime      = "uint32,range - client-side - seconds" # time, after which client forces handshake, and declines all incoming data
+ KeepaliveTimeout     = "uint32,range - client-side - seconds" # time from last data sending, after which keepalive is sent
+ MaxHandshakeAttempts = "uint32,range - client-side - amount"  # maximum attempts of handshake repetition

[Peer]
M PersistentKeepalive  = "uint32,range - client-side - seconds" # interval of persistent keepalive
```

### Junk packets

The amount of junk packets specified in `Jc` with a random size between `Jmin` and `Jmax` would be generated and sent prior every handshake

- `Jc: int`, recommended range is 4-12
- `Jmin: int` <= `Jmax:int`

> [!TIP]
> Junk packets do not carry any actual data, so there is no need to specify it on both sides. General recommendation is to use it on the client side only

> [!IMPORTANT]
> If Jmax >= system MTU (not the one specified in AWG), then the system can fracture this packet into fragments, which looks suspicious from the censor side

### Message paddings

- `S1: int` - padding of handshake initial message
- `S2: int` - padding of handshake response message
- `S3: int` - padding of handshake cookie message
- `S4: int` - padding of transport messages

### Message headers

Every message in wireguard has `uint32` type at the beginning of the packet. This field could be controlled by specifying the params below:

- `H1: string` - header range of handshake initial message
- `H2: string` - header range of handshake response message
- `H3: string` - header range of handshake cookie message
- `H4: string` - header range of transport message

Values could be specified as:
- range: `x-y`, x <= y; e.g. `123-456`
- single value `1234`

### Custom signature packets

These packets are being send prior to every handshake, in the same way as Junk packets do. The sending order is `I1`, `I2`, `I3`, `I4`, `I5`. If there is no value specified, the packet is skipped.

- `I1: string`
- `I2: string`
- `I3: string`
- `I4: string`
- `I5: string`

Value is a sequence of tags specified below:
- `<b 0x[seq]>` - static bytes tag. Dumps `[seq]` as-is to the packet. `[seq]` is hex-encoded sequence which represents bytes sequence (2 hex numbers per byte) and is always even-sized
- `<r [size]>` - random bytes tag. Dumps `[size]` amount of randomly-generated bytes to the packet
- `<rd [size]>` - random digits tag. Dumps `[size]` amount of randomly-generated bytes from `[0-9]` set to the packet
- `<rc [size]>` - random chars tag. Dumps `[size]` amount of randomly-generated bytes from `[a-zA-Z] set to the packet
- `<t>` - timestamp tag. Dumps 4-bytes long current system time in UNIX format

> [!TIP]
> Custom signature packets does not carry any actual data, so there is no need to specify it on both sides. General recommendation is to use it on the client side only

> [!IMPORTANT]
> If the final size of any packet exceeds system MTU, it would be fractured into fragments, which looks suspicious

### Tailscale 1.106.4 integration

Version v0.0.36 incorporates Tailscale wireguard-go commit
`5d2f71d368893e2a40c8e58ebedce5ebc42d0d00`. The module path remains
`github.com/LiuTangLei/wireguard-go`.

The update adds upstream hybrid ML-KEM-768 handshakes, multi-socket binds,
multi-queue TUN support, and the upstream `sync.Pool` allocation model with
the staged-packet limit. Shared receive slabs and the offset-based send API
were already included in v0.0.34. Consumers must use the current queue
options instead of the removed preallocated-pool and legacy queue constants.

Hybrid handshakes use `NewPeerConfig.Hybrid` and report their negotiated state
through `PeerSessionInfo`. Both peers must agree on the handshake mode using
the upstream control-plane capability negotiation. Classical WG and AWG
remain supported. AWG 3.1 headers, padding, header protection, random trailers,
and opt-in bounded ready TUN reads are preserved for both handshake modes.
Cookie challenges and trailer validation account for the larger hybrid
messages.

Consumers that mirror retried large handshakes over a fallback transport
should use `Device.PacketIsRetry` for an AWG device. It examines the current
immutable configuration without locking or modifying the packet. If an AWG
header range leaves no unambiguous retry bit, it conservatively identifies
large handshakes on their first attempt as well. A simultaneous configuration
change can cause the hint to miss an old-configuration packet. The package
function `PacketIsRetry` retains its upstream behavior for ordinary WG.

The release also ports the AmneziaWG v3.1.20261116 fixes for negative CPS
lengths, inverted junk-size bounds, and timer-duration synchronization while
retaining atomic AWG configuration snapshots. Invalid configurations leave
the previous AWG snapshot in place.

Core packages support CGO-free ARMv7 builds. As in v0.0.35, the optional
Outline adapter's `golang.getoutline.org/sdk/x@v0.2.0` DNS helper requires
CGO on Unix; a blanket `CGO_ENABLED=0 go build ./...` includes that adapter
and does not build. The CI cross-build matrix validates the core packages,
and native tests include the adapter with CGO enabled.

Version v0.0.38 bounds UAPI junk configuration before publishing the active
AWG snapshot: at most 65,535 bytes per packet, 4,096 packets, and 64 MiB of
junk payload per handshake. Configurations above the interface MTU remain
accepted within those limits. This rejects a full-width `jmin=0`,
`jmax=4294967295` range that otherwise overflowed the handshake sampler and
panicked, as well as configurations requesting excessive allocations.
An invalid update leaves the previous AWG snapshot active. Tailscale's
existing uint16 junk fields and handshake budget already exclude these
unsafe values; the validation now also protects direct UAPI consumers.
