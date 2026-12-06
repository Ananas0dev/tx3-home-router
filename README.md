# TX3 Home Router

Amlogic S905W (TX3 Mini) running Armbian as a Linux PPPoE router for a ~10 Mbps down / 450 Kbps up ADSL line.

## Architecture

- **WAN (`eth1`, USB ASIX AX88179B -> `ppp0`)**: Raw PPPoE to the ISP router/modem in bridge mode.
- **LAN (`eth0`)**: `192.168.2.0/24` with `dnsmasq` DHCP/DNS and `nftables` NAT/firewall.
- **SQM (`scripts/router-cake`)**: CAKE `diffserv4` on `ppp0` (450 Kbit/s upload, `dual-srchost`, `ack-filter`, `pppoe-llcsnap`) and `ifb-wan` (9400 Kbit/s download, `dual-dsthost`, `ingress`).
- **Dynamic UDP QoS (`ebpf/src/flow_classifier_v6.c` + `scripts/tx3-qos-v4`)**:
  - `tc` `clsact` eBPF classifier on `eth0` ingress/egress tracks bidirectional UDP flows in an 8,192-entry LRU hash map using 2-second rolling windows and GRO segment awareness (`skb->gso_segs`).
  - Identifies interactive game and voice/call UDP flows (excluding QUIC `443` and slow/bulk transfers), gates per-packet size (`<= 512 B` game, `<= 300 B` voice), and sets a temporary `skb->mark`.
  - `nftables` converts the mark to DSCP `AF41` (CAKE `Video` tin) and saves it into `conntrack` mark (`ct mark`), while preserving `ct mark` on mixed-size packets.
  - `act_ctinfo` on `ppp0` ingress restores `AF41` onto returning download packets before `ifb-wan` CAKE shapes them.
  - Sustained heavy TCP downloads (`ct bytes > 15 MB`) are marked `CS1` (`Bulk` tin) so browsing, video, and games stay fast.

## Contents

- `ebpf/` — V6 GRO-aware windowed UDP classifier (`src/flow_classifier_v6.c`, `src/flow_classifier_v6_shadow.c`), V5D, and earlier history
- `scripts/` — `router-cake`, `tx3-qos-v4`, `router-watch`, `wait-lan-ready`, `cutover-isp-pppoe`, `rollback-isp-router`
- `config/` — `nftables/`, `ppp/ip-up.d/`, `systemd-networkd/`
- `systemd/` — `pppoe-wan.service`, `router-cake.service`, `router-watch.service`, `tx3-qos-v4.service`
- `usb-ethernet/` — Kernel/driver patches for the AX88179B USB NIC

## Build eBPF

```sh
sudo apt install clang llvm libbpf-dev linux-libc-dev make gcc
make -C ebpf
```

By default `LAN_NET` is `192.0.2.0/24`; override at build time for your LAN:

```sh
make -C ebpf clean
make -C ebpf LAN_NET=0xC0A80200U LAN_MASK=0xFFFFFF00U
```

## License

See [NOTICE.md](NOTICE.md).
