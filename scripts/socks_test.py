#!/usr/bin/env python3
"""Interop helpers: TCP echo / UDP echo servers and SOCKS5 test clients.

  socks_test.py echo-servers TCP_PORT UDP_PORT      # run echo servers (foreground)
  socks_test.py tcp-echo SOCKS_PORT TCP_PORT [MB]  # upload MB random bytes, verify echo
  socks_test.py udp-echo SOCKS_PORT UDP_PORT [N]   # N datagrams via SOCKS5 UDP ASSOCIATE
"""
import hashlib, os, socket, socketserver, struct, sys, threading


def echo_servers(tcp_port, udp_port):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                d = self.request.recv(65536)
                if not d:
                    break
                self.request.sendall(d)

    class T(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    t = T(("127.0.0.1", tcp_port), H)
    threading.Thread(target=t.serve_forever, daemon=True).start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", udp_port))
    while True:
        d, a = u.recvfrom(65535)
        u.sendto(d, a)


def socks5_connect(sp, host, port):
    s = socket.create_connection(("127.0.0.1", sp), timeout=20)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
    r = s.recv(10)
    assert r[1] == 0, r
    return s


def tcp_echo(sp, tp, mb=3):
    data = os.urandom(int(mb * 1024 * 1024))
    s = socks5_connect(sp, "127.0.0.1", tp)
    got = bytearray()

    def rd():
        while len(got) < len(data):
            d = s.recv(65536)
            if not d:
                break
            got.extend(d)

    t = threading.Thread(target=rd)
    t.start()
    s.sendall(data)
    t.join(60)
    s.close()
    ok = bytes(got) == data
    print("tcp-echo", "OK" if ok else "FAIL", len(data), len(got), hashlib.md5(data).hexdigest()[:8])
    return ok


def udp_echo(sp, up, n=5):
    c = socket.create_connection(("127.0.0.1", sp), timeout=10)
    c.sendall(b"\x05\x01\x00")
    assert c.recv(2) == b"\x05\x00"
    c.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    r = c.recv(10)
    assert r[1] == 0, r
    relay = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    if relay[0] == "0.0.0.0":
        relay = ("127.0.0.1", relay[1])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    ok = 0
    for i in range(n):
        payload = os.urandom(100 + i * 300)
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", up)
        u.sendto(hdr + payload, relay)
        try:
            d, _ = u.recvfrom(70000)
        except socket.timeout:
            continue
        if d[3] == 1 and d[10:] == payload:
            ok += 1
    c.close()
    print("udp-echo", "OK" if ok == n else "FAIL", f"{ok}/{n}")
    return ok == n


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "echo-servers":
        echo_servers(int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "tcp-echo":
        sys.exit(0 if tcp_echo(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]) if len(sys.argv) > 4 else 3) else 1)
    elif cmd == "udp-echo":
        sys.exit(0 if udp_echo(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 5) else 1)
