# 来源说明

本仓库是 **anytls-zig 0.1.0** 的完整源码（自研实现）。

- 协议：与 [anytls-go](https://github.com/anytls/anytls-go) 线上兼容（wire-compatible），
  Zig 客户端可连 Go 服务端，Go 客户端可连 Zig 服务端。
- TLS：纯 Zig 的 [ianic/tls.zig](https://github.com/ianic/tls.zig)，基于提交
  `bd22bcb73f423389441a1de80bf031ef1b623cce`（"update to zig 0.17"，2026-10-03），
  以源码形式内置在 `vendor/tls/`，并打了若干性能补丁（见 `vendor/tls/PATCHES.md`）。
  无 OpenSSL、无 libc 依赖。
- 本源码树**不是**任何其他 anytls Zig 实现的 fork：文件结构、TLS 栈、会话层均为独立实现，
  与 `22p/anytls-zig` 无代码重合（后者使用 `std.crypto.tls` 且无 vendor）。

## 构建（克隆即编译，不需联网拉依赖）

```sh
zig build -Doptimize=ReleaseSafe -Dstrip=true            # 本机架构
zig build -Doptimize=ReleaseSafe -Dstrip=true -Dtarget=x86_64-linux
zig build -Doptimize=ReleaseSafe -Dstrip=true -Dtarget=aarch64-linux
zig build test
```

需要 Zig **0.17.1**（`build.zig.zon` 的 `minimum_zig_version = "0.17.0"`）。

## 被谁使用

- [OpenWrt-ant](https://github.com/qaz69s/OpenWrt-ant)：OpenWrt 25.12 包 `ant`（AnyTLS 服务端）
  + `luci-app-ant`。该仓库 `source/anytls-zig-0.1.0.tar.gz` 就是本仓库同一棵树的快照
  （已逐文件比对，与 `prebuilt/<arch>/Ant` 的编译输入一致）。
