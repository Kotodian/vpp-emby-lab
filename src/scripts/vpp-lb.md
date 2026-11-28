# VPP L4 load balancer

The datapath uses lb_plugin's weighted Maglev backend selection and flow
affinity. NAT44 ED performs output SNAT so public backends reply through the
LB. This is not a fixed NAT44 destination mapping. TLS stays on the backends.

Install vpp-lb-backends.conf as /etc/vpp-lb/backends.conf. Each row contains
one backend IPv4 address and a weight from 0 to 100; target port is TCP 443.
Positive weights divide new connections proportionally. Only the currently
provided backend is configured by default.

Connect to the running instance:

    /opt/vpp/bin/vppctl -s /run/vpp-lb/cli.sock

Commands inside the CLI (replace BACKEND_IP with an actual address):

    lb as 194.147.100.232/32 protocol tcp port 443 BACKEND_IP weight 100
    lb as 194.147.100.232/32 protocol tcp port 443 BACKEND_IP weight 0
    lb as 194.147.100.232/32 protocol tcp port 443 BACKEND_IP del
    show lb vips verbose

The first command adds the backend, or updates its weight if it exists.
Weight 0 stops assigning new flows while existing sticky entries remain.
Delete without flush also retains existing sticky entries until expiry.
Do not use flush to migrate established TCP connections: another backend
does not have their TCP state, so affected clients must reconnect.

CLI changes are live and do not rewrite /etc/vpp-lb/backends.conf. Update
that file as well to retain changes across restarts; editing the file alone
does not change the running pool.

Weight 0 is not automatic backup selection. There is no backend health
monitor or automatic primary/backup switch in these scripts yet. A future
controller can probe the backends and publish weight changes via lb as.

Client traffic for TCP 443 follows the LB path. Management SSH continues
through the punt tap to Linux. The current startup uses one worker and one
RX/TX queue; keep the single TX queue until its VM-specific loss is resolved.

Build through the repository entrypoint: make build-release.
Check the pool with show lb vips verbose, the return path with show nat44
sessions, and management delivery with show ip punt redirect.
