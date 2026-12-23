#!/bin/bash
# Entry point the quic-interop-runner calls; hq-interop reads TESTCASE,
# SSLKEYLOGFILE and QLOGDIR itself and exits 127 for unsupported test cases.
set -e
/setup.sh
if [ "$ROLE" = "client" ]; then
    /wait-for-it.sh sim:57832 -s -t 30
    # shellcheck disable=SC2086 # REQUESTS is a space-separated URL list.
    exec /hq-interop client $REQUESTS
else
    if [ "$TESTCASE" = "connectionmigration" ]; then
        # The endpoint has one socket, so the preferred address reaches it through NAT.
        iptables -t nat -A PREROUTING -p udp --dport 4433 -j REDIRECT --to-ports 443
        ip6tables -t nat -A PREROUTING -p udp --dport 4433 -j REDIRECT --to-ports 443
    fi
    exec /hq-interop server
fi
