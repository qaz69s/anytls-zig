#!/bin/sh
# Throughput benchmark: anytls client -> server, via SOCKS5, against a local
# raw-TCP source/sink (scripts/bench/anybench.c), so the target is never the
# bottleneck.
#
# Usage: scripts/bench.sh [-z ZIG_BIN_DIR] [-g GO_BIN_DIR] [-p PAIRS] [-t TESTS] [-r RUNS] [-n LABEL]
#   PAIRS: comma list of zz,gz,zg,gg   (client-server: z=Zig, g=Go; default all four)
#   TESTS: comma list of d1,u1,d8,u8   (download/upload, 1 or 8 parallel streams; default all)
#   RUNS : repetitions per cell (default 5); cells show "median (best)" MB/s
#   -c 0 : don't pin CPUs. Default on machines with >= 2 CPUs: the "client
#          machine" (load generator + proxy client) runs on CPU 0 and the
#          "server machine" (proxy server + target) on CPU 1, like two hosts
#          with one core each. Much more repeatable than letting 6+ busy
#          threads float over two shared vCPUs.
# Sizes: single stream moves 500 MB, 8 streams move 8 x 100 MB. MB = 10^6 bytes.
# Go binaries: GO_BIN_DIR/go-anytls-{server,client} (default /workspace/work/anytls-go-bin).
# Output: one markdown table row per pair: | label | pair | d1 | u1 | d8 | u8 |  (MB/s, median (best));
# stderr also shows every run and the proxy CPU time per GB (client+server processes).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ZB=zig-out/bin
GB=/workspace/work/anytls-go-bin
PAIRS=zz,gz,zg,gg
TESTS=d1,u1,d8,u8
RUNS=5
LABEL=
PIN=1
while getopts z:g:p:t:r:n:c: o; do
  case $o in
    z) ZB=$OPTARG;; g) GB=$OPTARG;; p) PAIRS=$OPTARG;; t) TESTS=$OPTARG;;
    r) RUNS=$OPTARG;; n) LABEL=$OPTARG;; c) PIN=$OPTARG;; *) exit 2;;
  esac
done
ZB=$(cd "$ZB" && pwd)

BENCH=${ANYBENCH:-/tmp/anybench}
if [ ! -x "$BENCH" ] || [ "$HERE/bench/anybench.c" -nt "$BENCH" ]; then
  ZIGC=${ZIG:-zig}
  "$ZIGC" cc -O2 -mcpu=baseline -o "$BENCH" "$HERE/bench/anybench.c" -lpthread || exit 1
fi

CL=; SV=
if [ "$PIN" = 1 ] && [ "$(nproc)" -ge 2 ] && command -v taskset >/dev/null; then
  CL="taskset -c 0"; SV="taskset -c 1"
fi
W=$(mktemp -d)
TP=19500
$SV "$BENCH" serve $TP >"$W/target.log" 2>&1 &
PIDS=$!
ZS=18543; GS=28543
$SV "$ZB/anytls-server" -l 127.0.0.1:$ZS -p benchpw >"$W/zs.log" 2>&1 &
PIDS="$PIDS $!"; ZSPID=$!
$SV "$GB/go-anytls-server" -l 127.0.0.1:$GS -p benchpw >"$W/gs.log" 2>&1 &
PIDS="$PIDS $!"; GSPID=$!
sleep 1
start_client() { # kind server_port socks_port
  if [ "$1" = z ]; then $CL "$ZB/anytls-client" -l 127.0.0.1:$3 -s 127.0.0.1:$2 -p benchpw >"$W/c$3.log" 2>&1 &
  else $CL "$GB/go-anytls-client" -l 127.0.0.1:$3 -s 127.0.0.1:$2 -p benchpw >"$W/c$3.log" 2>&1 &
  fi
}
cleanup() { kill $PIDS 2>/dev/null; sleep 0.2; kill -9 $PIDS 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT INT TERM

# CPU time (clock ticks) used so far by the proxy client + server processes.
ticks() { cat /proc/$CPID/stat /proc/$SPID/stat 2>/dev/null | awk '{t += $14 + $15} END {print t}'; }
HZ=$(getconf CLK_TCK)
# Wait (max ~20 s) until the machine is idle (<25% busy over 0.5 s), so a run
# doesn't overlap with unrelated load. Warns on stderr if it never gets quiet.
busy() { awk '/^cpu /{print $2+$3+$4+$7+$8+$9, $5+$6}' /proc/stat; }
quiet() {
  n=0
  while [ $n -lt 20 ]; do
    a=$(busy); sleep 0.5; b=$(busy)
    q=$(echo "$a $b" | awk '{u=$3-$1; i=$4-$2; print (u+i>0 && u/(u+i) < 0.25) ? 1 : 0}')
    [ "$q" = 1 ] && return 0
    n=$((n+1)); sleep 0.5
  done
  echo "  warning: machine busy (other load), results may be low" >&2
}
median() { sort -n | awk '{a[NR]=$1} END{ if (NR==0) print "-"; else printf "%s (%s)", a[int((NR+1)/2)], a[NR] }'; }

for pair in $(echo "$PAIRS" | tr , ' '); do
  c=$(echo $pair | cut -c1); s=$(echo $pair | cut -c2)
  sp=$ZS; [ "$s" = g ] && sp=$GS
  case $pair in zz) cp=11581;; gz) cp=11582;; zg) cp=11583;; gg) cp=11584;; esac
  start_client "$c" $sp $cp
  CPID=$!
  PIDS="$PIDS $CPID"
  SPID=$ZSPID; [ "$s" = g ] && SPID=$GSPID
  sleep 0.5
  # warm-up (session establishment, padding phase)
  $CL "$BENCH" run $cp $TP d 5 1 >/dev/null 2>&1
  line="| ${LABEL} | $c->$s |"
  for t in $(echo "$TESTS" | tr , ' '); do
    mode=$(echo $t | cut -c1); k=$(echo $t | cut -c2-)
    mb=500; [ "$k" -gt 1 ] && mb=100
    vals=""
    t0=$(ticks)
    i=0
    while [ $i -lt "$RUNS" ]; do
      quiet
      v=$($CL "$BENCH" run $cp $TP $mode $mb $k 2>>"$W/err.log")
      vals="$vals$v
"
      i=$((i+1))
    done
    t1=$(ticks)
    # proxy CPU seconds per GB moved (client + server processes, all runs)
    cpg=$(awk -v a=$t0 -v b=$t1 -v hz=$HZ -v r=$RUNS -v mb=$mb -v k=$k 'BEGIN{printf "%.2f", (b-a)/hz / (r*mb*k/1000)}')
    m=$(printf '%s' "$vals" | grep -v FAIL | median)
    printf '%s' "$vals" | grep -q FAIL && m="$m(FAIL)"
    line="$line $m |"
    echo "  $pair $t runs: $(printf '%s' "$vals" | tr '\n' ' ') -> $m MB/s; proxy CPU $cpg s/GB" >&2
  done
  echo "$line"
done
[ -s "$W/err.log" ] && { echo "errors:" >&2; cat "$W/err.log" >&2; }
grep -h . "$W/target.log" >&2 2>/dev/null
grep -h -i "error\|panic" "$W"/c*.log "$W/zs.log" "$W/gs.log" 2>/dev/null | head -5 >&2
exit 0
