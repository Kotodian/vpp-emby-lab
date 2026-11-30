# qBittorrent VCL 部署与调优

```text
BT TCP 和 µTP   qBittorrent → libtorrent → LDP/VCL → VPP TCP/UDP → DPDK WAN
SSH 和内核 DNS   Linux ↔ vpp-punt ↔ punt0 ↔ VPP ↔ DPDK WAN
本机 WebUI      127.0.0.1:8080 → VCL 代理 → qBittorrent
```

当前机器使用 Intel I350 1 GbE，WAN PCI 地址为 `0000:02:00.0`，VPP 接口为 `GigabitEthernet2/0/0`。qBittorrent 的 TCP 和 UDP 监听端口均为 `30643`。在其他机器部署前，核对启动和恢复脚本里的 PCI 地址、接口名、WAN 地址、网关和 DNS。

## 构建 release

从此仓库的 `dev` 构建带 DPDK 的 VPP release。验证时的 VPP 数据平面包含 `db783f4bc` 的 session queue pacing 优化。安装树包含 VPP、`vppctl`、插件和 VCL 库。

```bash
make install-ext-deps VPP_EXTERNAL_DPDK=yes
make build-release VPP_EXTERNAL_DPDK=yes
cmake --build build-root/build-vpp-native/vpp --target vcl_socket_proxy
```

把 `build-root/install-vpp-native/vpp` 中的产物复制到 `/opt/vpp-utp/releases/<release>`。部署前保存正在运行版本的二进制、库、插件和对应的调试符号。使用 `/etc/default/vpp-f0` 的 `VPP_INSTALL_DIR` 指定安装树，现有部署指向 `/opt/vpp-utp/current`。

qBittorrent 4.6.3 使用基于 libtorrent 2.0.10 的 fork。随机读优化的 release 源码为 `8017b1610`，包含此前的 µTP ACK 修复。在 libtorrent 源码目录构建，当前系统使用 GCC 13、Boost 1.83 和 OpenSSL。[libtorrent-vpp-lab](https://github.com/Kotodian/libtorrent-vpp-lab/tree/8017b16103ad307a1d39084c29657d3f17cc3341)

```bash
git submodule update --init deps/try_signal
cmake -S . -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_SHARED_LIBS=ON -Dbuild_tests=ON
cmake --build build-release --target torrent-rasterbar test_storage test_file test_utp
ctest --test-dir build-release --output-on-failure -R '^test_(storage|file|utp)$'
```

将 `libtorrent-rasterbar.so.2.0.10`、SONAME 链接 `libtorrent-rasterbar.so.2.0` 及匹配的调试符号放到 `/opt/qbit-libtorrent/releases/<commit>`。留存上一个版本及其安装路径。先用 `LD_LIBRARY_PATH=<release-dir> ldd -r /usr/bin/qbittorrent-nox` 验证依赖解析，再创建 `/etc/systemd/system/qbittorrent.service.d/92-libtorrent.conf`。挂载目标使用 `ldd /usr/bin/qbittorrent-nox` 在宿主机显示的实际库路径。

```ini
[Service]
BindReadOnlyPaths=/opt/qbit-libtorrent/releases/<commit>/libtorrent-rasterbar.so.2.0.10:/usr/lib/x86_64-linux-gnu/libtorrent-rasterbar.so.2.0.10
```

## 安装服务与配置

VPP 启动配置位于 `/etc/vpp-dpdk/startup-f0.conf`。当前环境用两个 DPDK RX 队列，worker 分别运行在核 2 和核 3，主线程在核 1。主机预留 1024 个 2 MiB hugepage。按目标机器的内存和 NUMA 分布预留可用 hugepage，再应用以下与 qBittorrent 相关的配置段。

```text
unix {
  nodaemon
  pidfile /run/vpp-dpdk/vpp.pid
  cli-listen /run/vpp-dpdk/cli.sock
  runtime-dir /run/vpp-dpdk
  coredump-size unlimited
  full-coredump
}
api-segment { prefix vpp-dpdk }
socksvr { socket-name /run/vpp-dpdk/api.sock }
cpu { main-core 1 corelist-workers 2-3 }
memory { main-heap-size 256M main-heap-page-size 2M default-hugepage-size 2M }
buffers { buffers-per-numa 32768 default data-size 2048 page-size 2M layout packed }
session { enable v4-session-table-buckets 1024 v4-halfopen-table-buckets 1024 wrk-mq-length 4096 }
tcp { cc-algo bbr rack byte-tracker mtu 1500 tso }
udp { tx-handoff }
dpdk {
  enable-tcp-udp-checksum
  dev 0000:02:00.0 {
    num-rx-queues 2
    num-rx-desc 2048
    num-tx-desc 4096
    tso on
  }
}
```

启用 `dpdk_plugin.so` 和 `tap_plugin.so`。可按部署中其他业务的需求保留其插件和地址配置。将经过验证的 `libvcl_ldpreload.so.27.02`、`libvppcom.so.27.02`、`libsvm.so.27.02`、`libvppinfra.so.27.02`、`libvlibapi.so.27.02`、`libvlibmemoryclient.so.27.02` 放进 VCL release 的 `lib/`。把 `build-root/build-vpp-native/vpp/bin/vcl_socket_proxy` 安装到同一 release 的 `bin/`，再以 `/var/lib/qbit-vcl/current` 指向该 release。qBittorrent 的 VCL 配置使用应用命名空间 socket 和 4 MiB 收发 FIFO。

从 VPP 仓库根目录安装以下文件。若主机已有 `qbittorrent.service`，保留其运行账号和配置目录。首次安装时，先创建运行 `/usr/bin/qbittorrent-nox --webui-port=8080` 的 `Type=simple` 服务，使用能访问 VCL socket 和数据目录的账号。对应的 drop-in 负责设置 VCL、核心转储、日志和内核 IP socket 访问策略。

```bash
install -m 0755 src/scripts/{vpp-f0-start,vpp-f0-stop,wan-watchdog,qbittorrent-vcl-start,qbittorrent-webui-proxy}.sh /usr/local/sbin/
install -m 0644 src/scripts/{vpp-f0,wan-watchdog,qbittorrent-webui}.service /etc/systemd/system/
install -m 0644 src/scripts/qbittorrent-webui.socket /etc/systemd/system/
install -D -m 0644 src/scripts/vpp-f0-core-systemd.conf /etc/systemd/system/vpp-f0.service.d/90-vcl.conf
install -D -m 0644 src/scripts/qbittorrent-vcl-systemd.conf /etc/systemd/system/qbittorrent.service.d/90-vcl.conf
install -D -m 0644 src/scripts/qbittorrent-vcl.conf /etc/vpp/qbittorrent-vcl.conf
install -d -m 0755 /var/log/qbit-vcl /var/log/vpp-dpdk
systemctl daemon-reload
```

启动 qBittorrent 和 watchdog 的脚本默认用仓库下 `build-vpp-lab-install/bin/vppctl` 检查 VPP。核对这两个脚本的 CLI 路径和动态库解析。以下命令中的 `vppctl` 使用 `/run/vpp-dpdk/cli.sock`，也可以在运维 shell 中定义这个函数。

```bash
vppctl() {
  local release=/opt/vpp-utp/current
  LD_LIBRARY_PATH="$release/lib/x86_64-linux-gnu" \
    "$release/bin/vppctl" -s /run/vpp-dpdk/cli.sock "$@"
}
```

从控制台或有独立管理通道的维护窗口执行首次切换。启动 watchdog 和 VPP，确认 `/run/wan-cutover`、DPDK 网卡与 SSH 路径正常后，再启动 qBittorrent。qBittorrent 的 systemd 依赖会拉起本机 WebUI socket。

```bash
systemctl enable --now wan-watchdog.service
systemctl start vpp-f0.service
test -e /run/wan-cutover && vppctl show version
test -S /run/vpp-dpdk/app_ns_sockets/default
ip route get 1.1.1.1
systemctl start qbittorrent.service
```

生产升级 libtorrent 时只替换 `92-libtorrent.conf` 指向的 release。执行 `systemctl daemon-reload`，正常重启 qBittorrent 一次，等现有任务恢复对端连接。应用启动异常时检查 core 和日志，再将 drop-in 还原到前一个已验证的 release。VPP 故障按下节的 Linux WAN 回退流程处理。

## 验证数据平面与故障回退

```bash
systemctl is-active vpp-f0.service qbittorrent.service wan-watchdog.service
basename "$(readlink -f /sys/bus/pci/devices/0000:02:00.0/driver)"
vppctl show app
vppctl show interface GigabitEthernet2/0/0
vppctl show hardware-interfaces GigabitEthernet2/0/0 detail
vppctl show interface rx-placement
vppctl show ip punt redirect
vppctl show tun
```

正常运行时 PCI 驱动为 `vfio-pci`，`show app` 中有 qBittorrent LDP 应用。`GigabitEthernet2/0/0` 的计数随 peer 流量增长，主机默认路由经 `vpp-punt` 用于内核流量。检查 qBittorrent PID 在 `ss -tunp` 中的内核 TCP/UDP socket 数应为零。WebUI 代理拥有独立的内核 loopback listener。

`wan-watchdog.service` 独立于 VPP 运行。VPP 崩溃后，它停止 qBittorrent 和 WebUI，等待正在写入的 core，随后将 WAN 交还 `igb` 并恢复 Linux 默认路由。`/var/lib/vpp-f0-wan-on-linux` 标记使 VPP 留在停机状态。恢复后从 SSH 或控制台核对 PCI 驱动为 `igb` 以及 Linux 默认路由。修复并验证故障原因后，由操作员决定再次启用 VPP。

VPP core 保存在 `/var/lib/vpp-cores`，qBittorrent core 保存在 `/var/lib/qbittorrent-cores`。用 core 对应的 release 二进制和符号做回溯。排查时查看 `journalctl -u vpp-f0.service -u qbittorrent.service -u wan-watchdog.service`、`/var/log/wan-watchdog.log` 和 `/var/log/vpp-wan-recovery.log`。检查 `LimitCORE`、`kernel.core_pattern` 和 core 目录的剩余空间。未分析的 core 需要保留。

## 调优与测量

SSH TUN `punt0` 保留 GSO 和校验和卸载，关闭 GRO 合并。打开 GRO 会让每个线程每轮执行 `tap-pre-input`，并在共享 TX 队列上做原子 trylock。`show tun` 应显示 `packet-coalesce 0`，`show node tap-pre-input` 应显示 `disabled`。启动脚本在创建 TUN 时应用此设置。线上重建 TUN 还需恢复原来的 punt redirect、Linux 地址、默认路由和 DNS。

```bash
vppctl show node tap-pre-input
vppctl show runtime
vppctl show threads
vppctl show errors
iostat -xmdy 2 3
```

取两次 `show runtime` 和 `show errors` 的差值，关注 `session-queue`、`dpdk-input`、TCP 重传和 DPDK TX 失败。取两次 `show interface` 的相同计数器计算链路速率。qBittorrent 实际上传应使用 WebUI API 的 `up_info_data` 差值，单位为 payload 字节。用 `/api/v2/sync/maindata?rid=0` 的 `queued_io_jobs`、`average_time_queue` 和活动 peer 数与 `iostat` 对照。`average_time_queue` 对应累计磁盘作业耗时的平均值，单位是微秒。通过本机已授权的 WebUI 调用这些接口。[qBittorrent 4.6.3 API 实现](https://github.com/qbittorrent/qBittorrent/blob/release-4.6.3/src/webui/api/synccontroller.cpp#L116-L151) · [作业耗时计算](https://github.com/qbittorrent/qBittorrent/blob/release-4.6.3/src/base/bittorrent/sessionimpl.cpp#L5623-L5633)

当前 qBittorrent 启用 TCP 和 µTP，常规上传限速为 `0`，使用 mmap 磁盘后端和 24 个异步 I/O 线程。Vertex 按现有 RSS 和清理规则选择任务。WebUI 采样仅访问本机 qBittorrent。测量过程中等对端自然重连，保持现有 tracker announce 周期。

做种时如果 `queued_io_jobs` 持续升高，先用 `iostat` 看读取大小、延迟和磁盘队列。这个环境的 `MADV_RANDOM` mmap 读在缓存未命中时会把一个 16 KiB peer 块拆成多个页读取。`8017b1610` 在 Linux 的随机读使用 `pread` 提交整个请求范围，顺序访问和需要 mmap 缓存处理的读仍走原路径。在同一阵列的临时文件上用 24 个线程随机读取 16 KiB 块，两个交替样本的加权吞吐由 5.67 MB/s 升至 8.99 MB/s。该测试只测存储读取。

本机 WebUI 已具备访问权限时，可用以下命令采样。用相同时间窗口比较累计 payload 字节，并记录活动对端数，防止把 swarm 负载波动误判为某个参数的效果。

```bash
curl -fsS http://127.0.0.1:8080/api/v2/transfer/info
curl -fsS 'http://127.0.0.1:8080/api/v2/sync/maindata?rid=0' |
  jq '.server_state | {queued_io_jobs, average_time_queue, total_peer_connections}'
```

### 线上对照记录

2026-11-30 关闭 `punt0` GRO 后，两个 DPDK worker 的 `tap-pre-input` 次数从合计约 632 万次/秒降到零。两个 worker 的主循环频率分别由 294、338 万次/秒升至 418、515 万次/秒。短窗口 DPDK TX 由 23.55 MB/s 到 23.79 MB/s，复测期间 DPDK TX 失败和网卡收发错误计数增量为零。原 SSH 连接在切换后仍处于 established，VPP 与 qBittorrent 的 PID 保持一致。

同日部署 libtorrent `8017b1610`。只重启了 qBittorrent。切换前采样 32.3 秒，切换后等对端重连 48 秒再采样 48.5 秒。

| 指标 | 切换前 | 切换后首轮 | 后续 48.5 秒复测 |
| --- | ---: | ---: | ---: |
| qBittorrent 平均 payload TX | 20.39 MB/s | 19.83 MB/s | 20.31 MB/s |
| DPDK 平均 TX | 22.77 MB/s | 21.62 MB/s | 22.43 MB/s |
| 在线 peer 数中位数 | 376 | 222 | 269 |
| 阵列平均读请求大小 | 4.10 KiB | 16.15 KiB | 16.22 KiB |
| 阵列读请求数 | 5038/s | 1144/s | 1173/s |
| 磁盘作业队列中位数 | 1792 | 0 | 0 |
| DPDK TX 错误增量 | 0 | 0 | 0 |

几次采样的对端数量不同。读请求大小和作业队列验证了存储路径的变化，上传速率为当时 swarm 的负载观测。qBittorrent 重启后重新以 VCL 应用挂载到原 VPP 进程，内核 TCP/UDP socket 数为零。实际挂载的 libtorrent 路径及 build ID 可在对应 release 的 `deployment.json` 和 `92-libtorrent.conf` 核对。
