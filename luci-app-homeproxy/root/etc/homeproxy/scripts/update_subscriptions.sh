#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run only one subscription update at a time.

RUN_DIR="/var/run/homeproxy"
mkdir -p "$RUN_DIR"

exec 9>"$RUN_DIR/subscription.lock"
flock -n 9 || exit 0

# services restarted by the update must not inherit the lock
/etc/homeproxy/scripts/update_subscriptions.uc 9>&-
