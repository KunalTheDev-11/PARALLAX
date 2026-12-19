"""Cross-platform Windows implementation of essential Linux/POSIX OSINT CLI utilities (whois, dig, host, strings, file)."""

from __future__ import annotations

import ipaddress
import re
import socket
import sys
from pathlib import Path


def _whois_tcp(server: str, query: str, timeout: float = 7.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall(f"{query}\r\n".encode("utf-8"))
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def cmd_whois(args: list[str]) -> int:
    target = next((a for a in args if not a.startswith("-")), "").strip()
    if not target or args[0:1] in (["-h"], ["--help"]):
        print("Usage: whois <domain|ip>")
        return 0 if args[0:1] in (["-h"], ["--help"]) else 1
    try:
        ip_obj = ipaddress.ip_address(target)
        out = _whois_tcp("whois.arin.net", f"n + {ip_obj}" if ip_obj.version == 4 else str(ip_obj))
        m_ref = re.search(r"ReferralServer:\s*whois://([^\s:/]+)", out, re.I)
        if m_ref:
            out = _whois_tcp(m_ref.group(1), str(ip_obj))
        print(out.strip())
        return 0
    except ValueError:
        pass

    dom = re.sub(r"^https?://", "", target.lower()).split("/")[0].split(":")[0]
    try:
        iana = _whois_tcp("whois.iana.org", dom)
        m_srv = re.search(r"(?:refer|whois):\s*([^\s]+)", iana, re.I)
        if m_srv:
            res = _whois_tcp(m_srv.group(1).strip(), dom)
            print(res.strip())
            return 0
        print(iana.strip())
        return 0
    except Exception as exc:
        import httpx
        r = httpx.get(f"https://rdap.org/domain/{dom}", timeout=8.0, follow_redirects=True)
        if r.status_code == 200:
            print(r.text[:4000])
            return 0
        print(f"whois error ({exc})", file=sys.stderr)
        return 1


def cmd_dig(args: list[str]) -> int:
    import dns.resolver

    if not args or args[0] in ("-h", "--help"):
        print("Usage: dig [@server] [-x ip | name] [A|AAAA|MX|NS|TXT|CNAME|SOA|PTR] [+short]")
        return 0
    short = "+short" in args
    nameservers = [a[1:] for a in args if a.startswith("@") and len(a) > 1]
    rdtypes = {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "CAA", "SRV"}
    req_type = "A"
    reverse_ip = ""
    target = ""
    skip_next = False
    for i, a in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if a in ("-x", "-t") and i + 1 < len(args):
            if a == "-x":
                reverse_ip = args[i + 1]
                req_type = "PTR"
            else:
                req_type = args[i + 1].upper()
            skip_next = True
        elif a.startswith("@") or a.startswith("+") or a.startswith("-"):
            continue
        elif a.upper() in rdtypes and target:
            req_type = a.upper()
        elif a.upper() in rdtypes and not target:
            req_type = a.upper()
        else:
            target = a
    if reverse_ip:
        try:
            target = ipaddress.ip_address(reverse_ip).reverse_pointer
        except ValueError:
            pass
    if not target:
        print("dig: missing host/domain", file=sys.stderr)
        return 1

    res = dns.resolver.Resolver(configure=not nameservers)
    if nameservers:
        try:
            ipaddress.ip_address(nameservers[0])
            res.nameservers = [nameservers[0]]
        except ValueError:
            res.nameservers = [str(r) for r in dns.resolver.resolve(nameservers[0], "A")]
    res.lifetime = 5.0
    try:
        ans = res.resolve(target, req_type)
        if short:
            for r in ans:
                print(r.to_text())
        else:
            print(f"; <<>> PARALLAX dig-win ({req_type}) {target} <<>>")
            print(";; ANSWER SECTION:")
            for r in ans:
                print(f"{ans.qname}\t\t{ans.rrset.ttl}\tIN\t{req_type}\t{r.to_text()}")
        return 0
    except Exception as exc:
        if not short:
            print(f"; <<>> dig status: {exc} <<>>")
        return 0


def cmd_host(args: list[str]) -> int:
    import dns.resolver

    if not args or args[0] in ("-h", "--help"):
        print("Usage: host [-t type] <name|ip>")
        return 0
    req_type = None
    target = ""
    i = 0
    while i < len(args):
        if args[i] == "-t" and i + 1 < len(args):
            req_type = args[i + 1].upper()
            i += 2
            continue
        if not args[i].startswith("-"):
            target = args[i]
        i += 1
    if not target:
        return 1
    try:
        ip_obj = ipaddress.ip_address(target)
        ans = dns.resolver.resolve(ip_obj.reverse_pointer, "PTR", lifetime=4.0)
        for r in ans:
            print(f"{ip_obj.reverse_pointer} domain name pointer {r.to_text()}")
        return 0
    except ValueError:
        pass
    except Exception as exc:
        print(f"Host {target} not found: {exc}")
        return 0

    types = [req_type] if req_type else ["A", "AAAA", "MX"]
    res = dns.resolver.Resolver()
    res.lifetime = 4.0
    for rt in types:
        try:
            ans = res.resolve(target, rt)
            for r in ans:
                if rt == "A":
                    print(f"{target} has address {r.to_text()}")
                elif rt == "AAAA":
                    print(f"{target} has IPv6 address {r.to_text()}")
                elif rt == "MX":
                    print(f"{target} mail is handled by {r.to_text()}")
                else:
                    print(f"{target} {rt} record {r.to_text()}")
        except Exception:
            pass
    return 0


def cmd_strings(args: list[str]) -> int:
    if not args or args[0] in ("-h", "--help"):
        print("Usage: strings [-n minlen] <file>")
        return 0
    min_len = 4
    files: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "-n" and i + 1 < len(args):
            min_len = max(2, int(args[i + 1]))
            i += 2
            continue
        if not args[i].startswith("-"):
            files.append(args[i])
        i += 1
    if not files:
        return 1
    pat = re.compile(rf"[\x20-\x7e]{{{min_len},}}".encode("ascii"))
    for fp in files:
        p = Path(fp)
        if not p.is_file():
            continue
        data = p.read_bytes()[:2_000_000]
        for m in pat.finditer(data):
            print(m.group(0).decode("ascii", "ignore"))
    return 0


def cmd_file(args: list[str]) -> int:
    if not args or args[0] in ("-h", "--help"):
        print("Usage: file <path> [...]")
        return 0
    sigs = [
        (b"MZ", "PE32/PE32+ executable (MS-DOS/Windows)"),
        (b"\x7fELF", "ELF executable/shared object (Linux/Unix)"),
        (b"%PDF-", "PDF document"),
        (b"\xff\xd8\xff", "JPEG image data"),
        (b"\x89PNG\r\n\x1a\n", "PNG image data"),
        (b"GIF8", "GIF image data"),
        (b"PK\x03\x04", "Zip archive data / OOXML"),
        (b"RIFF", "RIFF (WEBP/WAV/AVI) multimedia"),
        (b"SQLite format 3", "SQLite 3.x database"),
    ]
    for fp in args:
        if fp.startswith("-"):
            continue
        p = Path(fp)
        if not p.exists():
            print(f"{fp}: cannot open (No such file or directory)")
            continue
        head = p.read_bytes()[:64]
        desc = next((lbl for sig, lbl in sigs if head.startswith(sig)), None)
        if not desc:
            try:
                head.decode("utf-8")
                desc = "ASCII/UTF-8 text"
            except UnicodeDecodeError:
                desc = "data"
        print(f"{fp}: {desc}")
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        return 1
    cmd = sys.argv[1].lower()
    rest = sys.argv[2:]
    dispatch = {
        "whois": cmd_whois,
        "dig": cmd_dig,
        "host": cmd_host,
        "strings": cmd_strings,
        "file": cmd_file,
    }
    fn = dispatch.get(cmd)
    if not fn:
        print(f"Unknown shim command: {cmd}", file=sys.stderr)
        return 1
    return fn(rest)


if __name__ == "__main__":
    raise SystemExit(main())
