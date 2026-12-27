# anytls-zig

[anytls-go](https://github.com/anytls/anytls-go) 的 Zig 重写版本，与 Go 版本**线上协议兼容**（wire-compatible）：
Zig 客户端可以连 Go 服务端，Go 客户端可以连 Zig 服务端。

- Zig 版本：**0.17.1**（ziglang.org 当前最新稳定版，`minimum_zig_version = 0.17.0`）
- TLS：纯 Zig 的 [ianic/tls.zig](https://github.com/ianic/tls.zig)，基于提交
  `bd22bcb73f423389441a1de80bf031ef1b623cce`（"update to zig 0.17"，2026-10-03），**以源码形式内置在 `vendor/tls/`**，
  并打了几个性能补丁（AArch64/x86_64 AES-GCM 快速实现、自研 ChaCha20-Poly1305、每方向缓存展开后的密钥、聚合写、批量读，详见 `vendor/tls/PATCHES.md`）。无 OpenSSL、无 libc 依赖。
- 并发模型：`std.Io.Threaded` + `std.Thread`，每个连接 / 每个 stream 一个线程（阻塞 IO）。
- 生成的可执行文件不依赖 libc，默认即为静态链接。

## 构建

```sh
zig build -Doptimize=ReleaseSafe                 # 输出到 zig-out/bin/{anytls-server,anytls-client}
zig build -Doptimize=ReleaseSafe -Dstrip=true    # 去掉调试信息
zig build test                                   # 单元测试
# 交叉编译（静态）
zig build -Dtarget=x86_64-linux  -Doptimize=ReleaseSafe -Dstrip=true
zig build -Dtarget=x86_64-linux  -Dcpu=x86_64_v3 -Doptimize=ReleaseSafe -Dstrip=true   # 带 AES-NI/PCLMUL
zig build -Dtarget=aarch64-linux -Doptimize=ReleaseSafe -Dstrip=true
```

tls.zig 已内置在 `vendor/tls/`，构建不需要联网下载依赖。

构建选项建议（详见下文「性能」）：

- **x86_64**：用 `-Dcpu=x86_64_v3`（2015 年以后的 Intel/AMD 基本都支持）或 `-Dcpu=native`。
  不带的话（x86_64 baseline）没有 AES-NI，AES-GCM 走软件实现，客户端会优先协商 ChaCha20-Poly1305，吞吐量明显低。
- **aarch64**：默认 baseline 构建即可。AES-GCM 的快速实现在**运行时**检测 ARMv8 Crypto Extensions（`HWCAP_AES`/`HWCAP_PMULL`），
  所以通用的 aarch64 二进制在 Neoverse/Graviton/Ampere/Apple 等 CPU 上和 `-Dcpu=native` 一样快；
  没有该扩展的 CPU（如树莓派 4 的 Cortex-A72）自动回落到 std 实现并优先 ChaCha20。
  `-Dcpu=native` 在部分虚拟机上会因为 CPU 误识别（例如被屏蔽的 SVE）产生 SIGILL，此时用具体型号如 `-Dcpu=neoverse_n1`。
- **ReleaseSafe vs ReleaseFast**：优化后两者吞吐量在误差范围内（热点在 AES-GCM 与内核拷贝，不在边界检查），
  建议发布用 ReleaseSafe（保留运行时安全检查）。

## 使用

参数与 Go 版本一致（Go `flag` 风格：`-p xxx`、`-p=xxx`、`--p xxx` 均可）。日志级别用环境变量 `LOG_LEVEL`（debug/info/warn/error）。

### 日志时间与时区

日志时间戳是 RFC3339，默认 UTC（`2026-11-08T02:35:21Z`）。设置环境变量 **`LOG_TZ_OFFSET`**
可输出本地时间，取值形如 `+0800`、`+08:00`、`-0530`、`+0545`（也能接受 `UTC`/`Z`/`GMT` 表示 UTC）：

```sh
LOG_TZ_OFFSET=$(date +%z) ./anytls-server -l "[::]:8443" -p pass
# → INFO[2026-11-08T10:35:21+08:00] [Server] Listening TCP [::]:8443
```

实现上只做「epoch + 固定偏移」，不解析 TZif / TZ 数据库；跨夏令时需要外部传入当前偏移
（`date +%z` 就是当前生效值，所以脚本里用它最稳）。OpenWrt 包 `ant` 的 init 已经这么做了。

### 服务端

```sh
anytls-server -l 0.0.0.0:8443 -p 密码
```

| 参数 | 默认值 | 说明 |
|--|--|--|
| `-l` | `0.0.0.0:8443` | 监听地址 |
| `-p` | （必填） | 密码 |
| `-padding-scheme` | 空 | padding scheme 文件（格式见 docs/protocol.md），客户端 md5 不一致时下发 |
| `-cert` / `-key` | 空 | **新增**：PEM 证书 / 私钥文件（RSA、ECDSA P-256/P-384、Ed25519）。不指定则启动时生成自签名证书 |

### 客户端

```sh
anytls-client -l 127.0.0.1:1080 -s 服务器:8443 -p 密码
anytls-client -l 127.0.0.1:1080 -s 'anytls://密码@example.com:8443/?sni=real.example.com'
```

| 参数 | 默认值 | 说明 |
|--|--|--|
| `-l` | `127.0.0.1:1080` | 本地代理监听地址（SOCKS5 / SOCKS4(a) / HTTP 自动识别） |
| `-s` | （必填） | 服务器地址 `host:port` 或 `anytls://` 链接 |
| `-sni` | 空 | TLS SNI；为空或为 IP 时不发送 SNI（与 Go 一致） |
| `-p` | （必填） | 密码 |
| `-m` | `5` | 空闲会话检查时至少保留的空闲会话数（minIdleSession） |
| `-dr` | `false` | 禁用会话复用 |

环境变量：`CLIENT_DEBUG_SESSION_POOL=1` 打印会话池日志；`CLIENT_DEBUG_PADDING_SCHEME=1` 忽略服务器下发的 padding scheme。

示例：

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
curl -x http://127.0.0.1:1080 http://example.com/
```

## 已实现功能

协议（docs/protocol.md，版本 2）：

- TLS 传输；认证 `sha256(password) | uint16 padding0 长度 | padding0`
- 帧格式 `cmd(u8) | streamId(u32 BE) | length(u16 BE) | data`
- 全部命令：waste、syn、psh、fin、settings、alert、updatePaddingScheme、synack、heartRequest/heartResponse、serverSettings
- padding scheme 解析与应用（默认方案与 padding.go 一致，md5 也一致）：`stop`、区间随机、`c` 检查符号、
  包 0（认证）padding、包计数按 TLS 写次数、cmdSettings + SYN + 目标地址合并为包 1 的缓冲逻辑、不足时 cmdWaste 填充
- 服务端：未收到 cmdSettings 即收到 SYN 时发送 cmdAlert 并关闭；md5 不同时下发 cmdUpdatePaddingScheme；
  v>=2 时回复 cmdServerSettings；出站 TCP 握手完成后回 cmdSYNACK（失败时带错误信息）；中继结束只关 stream 不关 session
- 客户端：收到 cmdUpdatePaddingScheme 后更新进程内 scheme（之后新建的会话使用）；收到 cmdAlert 打印并关闭；
  v2 下打开第 2 个及以后的 stream 若 3 秒内没收到 cmdSYNACK 则关闭该会话（Go 的 synDone 看门狗）；对 cmdHeartRequest 回复
- 会话多路复用（一个 session 多个 stream，streamId 单调递增），本端关闭发 cmdFIN，收到 cmdFIN 不回复
- 客户端会话池：优先复用 `seq` 最大的空闲会话；stream 结束且会话正常时放回空闲池；每 30 秒检查一次，
  关闭空闲超过 30 秒的会话，但保留最新的 `-m` 个（与 Go client.go 的默认参数和算法一致）
- 目标地址：sing `M.Socksaddr` 格式（ATYP 1/3/4 + 地址 + 端口）
- UDP over TCP：sing uot v2（`sp.v2.udp-over-tcp.arpa`，`isConnect` + Socksaddr 请求，包格式
  `[uot 地址(ATYP 0/1/2)] + u16 长度 + 数据`），服务端与客户端（SOCKS5 UDP ASSOCIATE）均已实现
- 服务端自签名证书（启动时生成）或加载证书文件
- 客户端本地入站：SOCKS5（CONNECT、UDP ASSOCIATE，无认证）、SOCKS4/4a（CONNECT）、HTTP 代理（CONNECT 与普通 `http://` 绝对 URI 请求）
- `anytls://` URI（docs/uri_scheme.md）：auth（百分号解码）、主机、端口（缺省 443）、`sni`；`insecure` 与片段被忽略（客户端始终跳过证书校验）

## 与 Go 版本的差异 / 限制

1. **TLS 版本**：tls.zig 的服务端只支持 TLS 1.3（Go 服务端支持 1.2/1.3）。Go 客户端和所有主流实现默认都用 TLS 1.3，互通无影响；只支持 TLS 1.2 的客户端无法连接 Zig 服务端。Zig 客户端支持 TLS 1.2/1.3。
2. **自签名证书**：Go 生成 RSA-2048、有效期 ±1 小时；Zig 生成 ECDSA P-256、有效期 1 年（CN=anytls）。两边客户端都不校验证书，所以无影响。另外新增了 `-cert/-key`。
3. **证书校验**：客户端与 Go 示例客户端一样不校验服务器证书（InsecureSkipVerify），不支持 `TLS_KEY_LOG`。
4. **写超时**：Go 对控制帧设置 5 秒写超时，Zig 版未实现（依赖 TCP 本身与 v2 的 SYNACK 3 秒看门狗）。
5. **Stream 管道**：Go 用同步 pipe；Zig 用 256 KiB 的环形缓冲 pipe（首次收到数据时分配，仍有背压，转发时直接从环形缓冲写出，不再额外拷贝）。收到 FIN 时已缓存的数据会先交付再 EOF。
6. **健壮性**：对不应携带数据的命令或未知命令，Zig 会把 data 读出丢弃（Go 不读，会导致帧错位）。复用的空闲会话打开 stream 失败时会自动换新会话重试一次（Go 直接报错）。
7. **fallback**：认证失败直接关闭连接，与 Go 一样未实现 fallback。
8. **HTTP 入站**：普通 HTTP 代理只改写第一个请求（去掉 Proxy-Connection/Proxy-Authorization，绝对 URI 改为路径），同一连接后续请求原样转发到同一目标；不支持 SOCKS5 用户名密码认证与 UDP 分片（FRAG≠0 丢弃）。
9. **URI**：缺省端口按 uri_scheme.md 补 443（Go 示例客户端要求必须带端口）；密码做百分号解码（Go 用 `User.String()` 会保留编码）。
10. **client 名称**：cmdSettings 中 `client=anytls-zig/0.1.0`（按 docs/client-name.md 要求填写真实名称）。
11. **资源模型**：线程模型，每个服务端 stream 占 2 个线程（处理 + 中继），每个会话 1 个接收线程；超大并发下内存占用高于 Go 协程。
12. **日志**格式与 logrus 不同；主动心跳（发送 cmdHeartRequest）与 Go 一样未实现，只做应答。
13. **TLS 记录**：Zig 尽量发满 16 KiB 的 TLS 记录并把一次写入的多个记录合并成一次 `send`（Go 也是 16 KiB 上限），
    中继读缓冲为 64 KiB−7 字节（加上 7 字节帧头正好 4 条满记录）。padding 阶段（前若干个包）的分包方式与之前完全相同。
14. 性能：见下节。

## 性能

### 测试方法

`scripts/bench.sh`（负载工具 `scripts/bench/anybench.c`，用 `zig cc` 自动编译）：
本地 raw TCP 源/汇服务器（不经过 HTTP，不会成为瓶颈），通过 SOCKS5 走 anytls 客户端 → 服务端，测
单流下载（d1，500 MB）、单流上传（u1，500 MB）、8 路并发下载/上传（d8/u8，8×100 MB）。所有数据是伪随机图样，
接收端逐字节校验（数据错一个字节该次运行即判失败）。每格跑 5 次，表中为 **中位数（最好值）MB/s**（MB = 10^6 字节），
另外输出代理两个进程每传 1 GB 消耗的 CPU 秒数。默认把「客户端机器」（负载工具 + anytls-client）绑在 CPU 0、
「服务器机器」（anytls-server + 目标服务器）绑在 CPU 1，模拟两台单核主机，结果更稳定；`-c 0` 关闭绑核。

```sh
scripts/bench.sh -z zig-out/bin -g /path/to/go-bins            # 4 种组合 × d1,u1,d8,u8
scripts/bench.sh -z zig-out/bin -p zz,gg -t d1,u1 -r 5 -n label
```

测试机：沙箱虚拟机，2 vCPU aarch64 Neoverse V2（有 steal，单次结果波动可达 ±20%，请看中位数），
Go 1.24.5 参考实现，Zig 0.17.1。

### 结果（绑核，MB/s，中位数（最好值））

| 构建 | 组合 | 单流下载 | 单流上传 | 8 流下载 | 8 流上传 | 代理 CPU s/GB（d1） |
|--|--|--|--|--|--|--|
| 优化前 ReleaseSafe baseline | Zig→Zig | 263 (270) | 244 (255) | 269 (284) | 260 (270) | 6.50 |
| 优化前 ReleaseFast neoverse_n1 | Zig→Zig | 383 (447) | 358 (395) | 460 (480) | 384 (423) | 3.81 |
| **优化后 ReleaseFast neoverse_n1** | Zig→Zig | **1229 (1334)** | **1398 (1466)** | **1077 (1407)** | **1193 (1306)** | **1.14** |
| 优化后 ReleaseSafe neoverse_n1 | Zig→Zig | 1294 (1448) | 1238 (1376) | 1094 (1143) | 1099 (1147) | 1.14 |
| 优化后 ReleaseFast baseline（通用 aarch64） | Zig→Zig | 1219 (1310) | 1357 (1364) | 1098 (1166) | 1068 (1208) | 1.18 |
| 优化后 ReleaseSafe baseline（通用 aarch64） | Zig→Zig | 1263 (1310) | 1291 (1320) | 1043 (1093) | 1013 (1021) | 1.16 |
| Go 参考实现 | Go→Go | 930 (1082) | 977 (1051) | 980 (1182) | 1073 (1151) | 1.63 |
| 优化后 ReleaseFast neoverse_n1 | Go→Zig | 1205 (1297) | 997 (1112) | 1188 (1295) | 1075 (1162) | 1.23 |
| 优化后 ReleaseFast neoverse_n1 | Zig→Go | 988 (1076) | 1163 (1312) | 1054 (1076) | 1168 (1214) | 1.52 |

不绑核（两个进程在 2 个 vCPU 上自由调度）：优化后 Zig↔Zig 1218 / 1133 / 1245 / 1226，Go↔Go 852 / 972 / 1062 / 1102，
优化前（ReleaseFast neoverse_n1）445 / 426 / 398 / 401（顺序同上表四列）。

（旧的测法——python `http.server` + curl 下载 100 MB——测到的是 Zig 117/205 MB/s、Go 384 MB/s，那里 python 本身占了大量 CPU；
新测法下 Go 的数字也更高。）

### 做了哪些优化（按影响从大到小）

1. **AArch64 AES-GCM 快速实现**（`vendor/tls/src/fast_gcm.zig`）：std 的实现每轮 `aese` 用零密钥再单独 `eor` 轮密钥，
   GHASH 把状态放在 128 位整数（通用寄存器对）里，每次 `pmull` 都要在通用寄存器和 SIMD 寄存器之间来回搬运。
   新实现全部在向量寄存器中：`aese/aesmc` 带轮密钥（可融合），CTR 每次 8 块，GHASH 8 块聚合一次约简，
   加密时 CTR 与上一组 GHASH 交错，解密单趟（校验失败清零输出）。16 KiB 记录：std ≈1.05 GB/s → ≈4.7–5.0 GB/s（Go ≈2.5 GB/s 加密 / 5 GB/s 解密）。
   结果与 std 逐位一致（单元测试覆盖各种长度和 5 字节重叠的原地解密）。运行时检测 CPU 特性，通用 aarch64 构建同样受益。
2. **去掉每帧堆分配**：原来每个数据帧都 `alloc(帧头+数据)` 再拷贝；32 KiB 的分配在 smp_allocator 里走 mmap/munmap，
   服务端 17% 的时间耗在 `munmap` 引起的 TLB flush 上。现在帧头放栈上，帧头和数据作为两段直接聚合写进 TLS 记录。
3. **TLS 记录打包 + 合并发送**：给 tls.zig 加了 `writeVecAll`，把多段数据按满 16 KiB 记录直接在输出缓冲里原地加密，
   最后一次 `send`；输入/输出缓冲各扩大到 4 条记录（约 64 KiB）。原来 32 KiB 的中继读会产生 16384+16384+7 字节
   三条记录、三次 `sendmsg`。现在中继读 64 KiB−7 字节，一帧正好 4 条满记录、一次 `sendmsg`。
4. **接收侧零拷贝解析**：会话接收循环用 128 KiB 缓冲直接接收 tls.zig 解密的明文（保证尾部空间 ≥ 一条记录，
   tls.zig 就直接解密到这里），帧头和 PSH 数据就地解析，数据按到达的片段直接写入 stream 的管道，
   不再要求整帧连续；一次 `recv` 收到的所有完整记录一次性批量解密（`readReady`），减少管道唤醒次数。
5. **环形缓冲 pipe**：固定 256 KiB 环形缓冲，热路径不再分配/搬移；写端在锁外拷贝；读端 `peek2` 借出数据，
   用一次 `writev` 直接写到目标 socket（省掉一次 memcpy，环绕时也只一次系统调用）。
6. TCP_NODELAY（与 Go 默认一致）。

系统调用对比（单流下载 200 MB）：服务端 `sendmsg` 18290 → 3056、`mmap+munmap` 12150 → 0；客户端 `recvmsg` 12224 → 3062、
`futex` 27587 → 11786。

### 剖析结果（perf，单流下载，占全部 CPU 采样的比例）

| 热点 | 优化前 | 优化后 |
|--|--|--|
| AES-CTR（std `modes.ctr`，两端） | 22.5% | — |
| GHASH（std `ghash_polyval`，两端） | 10.9% | — |
| AES-GCM（fast_gcm，含 GHASH，两端） | — | 约 32%（吞吐量高 3 倍以上） |
| 服务端 `munmap` → `tlb_flush` | 17.4% | 0 |
| 内核 socket 拷贝（copy_to/from_user，含负载工具） | 约 8% | 约 29% |
| 用户态 memcpy | 约 2.6% | 约 4% |
| CPU 空闲（流水线等待） | 12.5% | 约 5% |

剩余的时间主要是 AES-GCM 本身和内核的 socket 拷贝（每个字节在本机回环上要经过 4 次 socket），
与 Go 处在同一量级；Zig 在单流上比 Go 快约 20–40%，代理 CPU 消耗少约 30%，8 流并发与 Go 持平。

### 已知差距 / 局限

- **x86_64** 仍用 std 的 AES-NI + PCLMUL 实现（本机无法实测 x86 性能，只在 qemu 下验证了正确性）；
  std 的 GHASH 在 x86 上同样是 128 位整数实现，预计比 Go 的汇编慢。x86_64 baseline 构建没有 AES-NI，请用 `x86_64_v3`。
- 8 路并发时每个 stream 占用独立线程，上下文切换比 Go 协程多，因此多流场景只与 Go 持平。
- 客户端接收侧仍有一次「解密缓冲 → stream 环形缓冲」的 memcpy（约 2–3% CPU）。

## 互通测试

`scripts/interop-test.sh ZIG_BIN_DIR GO_SERVER GO_CLIENT` 会启动 `python3 -m http.server`、TCP/UDP 回显服务器以及 4 种组合，
逐一测试：小文件、5 MB 文件 md5、16 路并发 5 MB 下载、3 MB 上传回显（TCP）、5 个 UDP 包回显（SOCKS5 UDP ASSOCIATE → uot）。

```
PASS  zig-client->zig-server: small=[hello anytls] 5MB=ok parallel16=16/16 | tcp-echo OK | udp-echo OK 5/5
PASS  go-client->zig-server:  small=[hello anytls] 5MB=ok parallel16=16/16 | tcp-echo OK | udp-echo OK 5/5
PASS  zig-client->go-server:  small=[hello anytls] 5MB=ok parallel16=16/16 | tcp-echo OK | udp-echo OK 5/5
PASS  go-client->go-server:   small=[hello anytls] 5MB=ok parallel16=16/16 | tcp-echo OK | udp-echo OK 5/5
```

上述测试分别用 aarch64 本机构建（ReleaseSafe）和 x86_64 静态构建（ReleaseSafe，在 qemu-x86_64 用户态模拟下运行）各跑了一遍，全部通过。

另外手工验证过：自定义 `-padding-scheme` 下发（Go 服务端→Zig 客户端、Zig 服务端→Go 客户端，md5 一致）、会话复用、
空闲会话清理（24 个空闲会话 60 秒后收敛到 5 个）、出站连接失败时的 cmdSYNACK 错误信息、HTTP 代理/SOCKS4a 入站、
`-cert/-key`（ECDSA 与 RSA 证书）、`anytls://` 链接、经服务端解析真实域名。

## 源码结构

| 文件 | 内容 |
|--|--|
| `src/session.zig` | 帧、Session（收包循环、写入 + padding）、Stream、客户端会话池 |
| `src/padding.zig` | padding scheme 解析 / 生成 |
| `src/conn.zig` | tls.zig 连接封装、TCP 连接、拨号 |
| `src/socksaddr.zig` | sing Socksaddr 编解码（socks / uot 两种 ATYP） |
| `src/uot.zig` | sing udp-over-tcp v2 服务端 |
| `src/inbound.zig` | 客户端 SOCKS5/SOCKS4/HTTP 入站、SOCKS5 UDP |
| `src/cert.zig` | 自签名 ECDSA 证书（手写 DER） |
| `src/pipe.zig`、`src/relay.zig` | stream 环形缓冲管道、双向转发 |
| `vendor/tls/` | 内置的 tls.zig（含性能补丁，见 `vendor/tls/PATCHES.md`；`src/fast_gcm.zig` 为 AArch64 AES-GCM） |
| `scripts/bench.sh`、`scripts/bench/anybench.c` | 吞吐量基准测试 |
| `src/server_main.zig`、`src/client_main.zig` | 两个可执行文件入口 |
| `src/flags.zig`、`src/log.zig`、`src/stringmap.zig`、`src/rt.zig` | 参数解析、日志、k=v 解析、运行时句柄 |

## 构建环境备注

开发所用沙箱是 aarch64（Neoverse V2）虚拟机：Zig 按 MIDR 识别成带 SVE 的 CPU，但虚拟机屏蔽了 SVE，
导致 `zig build` 本机编译出的构建器（maker/configurer）报 SIGILL。在该环境下用一个小包装脚本强制
`-mcpu=baseline` 并使用 baseline 编译的 maker 规避；在正常机器上直接 `zig build` 即可，与本项目代码无关。
