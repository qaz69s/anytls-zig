#!/bin/sh
# Interop test: Zig/Go anytls clients x servers, via curl + echo servers.
# Usage: scripts/interop-test.sh ZIG_BIN_DIR GO_SERVER_BIN GO_CLIENT_BIN
# (Go binaries: cd anytls-go && go build -o /tmp/go-anytls-server ./cmd/server && go build -o /tmp/go-anytls-client ./cmd/client)
set -u
ZB=${1:-zig-out/bin}
GS=${2:-/tmp/go-anytls-server}
GC=${3:-/tmp/go-anytls-client}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
cd "$W" || exit 1
echo "hello anytls" > index.html
head -c 5000000 /dev/urandom > big.bin
WANT=$(md5sum big.bin | cut -d' ' -f1)

python3 -m http.server 18080 --bind 127.0.0.1 >/dev/null 2>&1 &
PIDS="${PIDS:-} $!"
python3 "$HERE/socks_test.py" echo-servers 19000 19001 >/dev/null 2>&1 &
PIDS="${PIDS:-} $!"
LOG_LEVEL=${LOG_LEVEL:-debug} "$ZB/anytls-server" -l 127.0.0.1:18443 -p pw >zs.log 2>&1 &
PIDS="${PIDS:-} $!"
"$GS" -l 127.0.0.1:28443 -p pw >gs.log 2>&1 &
PIDS="${PIDS:-} $!"
sleep 1
"$ZB/anytls-client" -l 127.0.0.1:11080 -s 127.0.0.1:18443 -p pw >zc-zs.log 2>&1 &
PIDS="${PIDS:-} $!"
"$GC" -l 127.0.0.1:21080 -s 127.0.0.1:18443 -p pw >gc-zs.log 2>&1 &
PIDS="${PIDS:-} $!"
"$ZB/anytls-client" -l 127.0.0.1:31080 -s 127.0.0.1:28443 -p pw >zc-gs.log 2>&1 &
PIDS="${PIDS:-} $!"
"$GC" -l 127.0.0.1:41080 -s 127.0.0.1:28443 -p pw >gc-gs.log 2>&1 &
PIDS="${PIDS:-} $!"
sleep 2

fail=0
for pair in "11080:zig-client->zig-server" "21080:go-client->zig-server" "31080:zig-client->go-server" "41080:go-client->go-server"; do
  p=${pair%%:*}; name=${pair#*:}
  r1=$(curl -sS -m 20 --socks5-hostname 127.0.0.1:$p http://127.0.0.1:18080/index.html)
  r2=$(curl -sS -m 60 --socks5-hostname 127.0.0.1:$p http://127.0.0.1:18080/big.bin | md5sum | cut -d' ' -f1)
  par=$(seq 1 16 | xargs -P 16 -I{} sh -c "curl -sS -m 90 --socks5-hostname 127.0.0.1:$p http://127.0.0.1:18080/big.bin | md5sum" | grep -c "$WANT")
  te=$(python3 "$HERE/socks_test.py" tcp-echo $p 19000 3 2>&1)
  ue=$(python3 "$HERE/socks_test.py" udp-echo $p 19001 5 2>&1)
  st=PASS
  [ "$r1" = "hello anytls" ] && [ "$r2" = "$WANT" ] && [ "$par" = 16 ] || st=FAIL
  case "$te$ue" in *FAIL*|*Error*|*Traceback*) st=FAIL;; esac
  [ $st = FAIL ] && fail=1
  echo "$st  $name: small=[$r1] 5MB=$([ "$r2" = "$WANT" ] && echo ok || echo bad) parallel16=$par/16 | $te | $ue"
done
if [ $fail = 1 ]; then
  for f in zs.log gs.log zc-zs.log gc-zs.log zc-gs.log gc-gs.log; do
    [ -s $f ] && { echo "--- $f (tail)"; tail -n 15 $f; }
  done
fi
kill $PIDS 2>/dev/null
sleep 0.3
kill -9 $PIDS 2>/dev/null
rm -rf "$W"
exit $fail
