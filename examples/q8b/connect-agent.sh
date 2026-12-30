#!/bin/sh
# A single foreground relay. launchd restarts it after either end disconnects.
set -eu
cd "$HOME/.local/share/iota/q8b"
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export DOCKER_CONTEXT=orbstack
test "$(docker inspect -f '{{.State.Running}}' iota-q8b-site-1)" = true
exec socat -t 2 \
  "EXEC:/usr/bin/ssh -T -F /dev/null -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=./q8b_known_hosts -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -i ./ipc/id_ed25519 iota-link@$IOTA_AGENT_HOST" \
  "EXEC:docker exec -i iota-q8b-site-1 /etc/iota/accept-ipc"
