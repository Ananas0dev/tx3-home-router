# TX3 Home Router

Amlogic S905W (TX3 Mini) running Armbian as a Linux PPPoE router for a ~10 Mbps down / 450 Kbps up ADSL line.

## Architecture

- **WAN (`eth1`, USB ASIX AX88179B -> `ppp0`)**: Raw PPPoE to HA35 modem in bridge mode.
- **LAN (`eth0`)**: `192.168.2.0/24` with `dnsmasq` DHCP/DNS and `nftables` NAT/firewall.
- **SQM (`scripts/router-cake`)**: CAKE `diffserv4` on `ppp0` (450 Kbit/s upload, `dual-srchost`, `ack-filter`, `pppoe-llcsnap`) and `ifb-wan` (10 Mbit/s download, `dual-dsthost`, `ingress`).
- **Behavioral UDP QoS (`ebpf/` + `scripts/tx3-qos-v4`)**: `tc` `clsact` eBPF classifier on `eth0` ingress/egress that tracks bidirectional UDP flow stats in an LRU hash map, marks interactive flows, maps them to `AF41` + `ct mark` in `nftables`, and restores DSCP on download via `act_ctinfo`.

## Contents

- `ebpf/` — Behavioral UDP flow classifier C sources (`src/` for V5D, `history/` for V3–V5C) and `Makefile`
- `scripts/` — `router-cake`, `tx3-qos-v4`, `router-watch`, `wait-lan-ready`, `cutover-stc-pppoe`, `rollback-ha35-router`
- `config/` — `nftables/`, `ppp/ip-up.d/`, `systemd-networkd/`
- `systemd/` — `pppoe-stc.service`, `router-cake.service`, `router-watch.service`, `tx3-qos-v4.service`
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
