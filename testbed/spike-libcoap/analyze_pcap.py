"""Spike pcap çözümleyici (iterasyon 11a). Saf Python, bağımlılık yok.

    python analyze_pcap.py <pcap> <istemci_ip> [--limit N]

Her istemci paketi ve sunucu yanıtı için: yön, çerçeve boyutu (B, Ethernet dahil),
CoAP tipi/kodu, token uzunluğu, option sırası (numara:uzunluk), OSCORE option'ının
bayrak/PIV/kid'i. DTLS'te kayıt içerik tipleri ve el sıkışma sayısı. Yük ve anahtar
basılmaz."""
import argparse
import struct
from collections import Counter

TYPES = {0: "CON", 1: "NON", 2: "ACK", 3: "RST"}


def frames(path):
    with open(path, "rb") as f:
        gh = f.read(24)
        magic = struct.unpack("<I", gh[:4])[0]
        e = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        ns = magic in (0xA1B23C4D, 0x4D3CB2A1)
        link = struct.unpack(e + "I", gh[20:24])[0]
        off = {1: 14, 113: 16, 276: 20}[link]
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            s, us, incl, orig = struct.unpack(e + "IIII", h)
            data = f.read(incl)
            ip = data[off:]
            if not ip or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            ihl = (ip[0] & 15) * 4
            src = ".".join(map(str, ip[12:16]))
            udp = ip[ihl:]
            sp, dp, ulen = struct.unpack(">HHH", udp[:6])
            yield s + us / (1e9 if ns else 1e6), src, sp, dp, udp[8:ulen], orig


def coap(p):
    if len(p) < 4 or p[0] >> 6 != 1:
        return None
    tkl = p[0] & 15
    r = {"type": TYPES[(p[0] >> 4) & 3], "code": f"{p[1] >> 5}.{p[1] & 31:02d}",
         "mid": struct.unpack(">H", p[2:4])[0], "tkl": tkl, "opts": [], "oscore": None}
    i, num = 4 + tkl, 0
    while i < len(p) and p[i] != 0xFF:
        d, ln = p[i] >> 4, p[i] & 15
        i += 1
        if d == 13:
            d = p[i] + 13; i += 1
        elif d == 14:
            d = struct.unpack(">H", p[i:i + 2])[0] + 269; i += 2
        if ln == 13:
            ln = p[i] + 13; i += 1
        elif ln == 14:
            ln = struct.unpack(">H", p[i:i + 2])[0] + 269; i += 2
        num += d
        val = p[i:i + ln]
        i += ln
        r["opts"].append(f"{num}:{ln}")
        if num == 9:
            r["oscore"] = oscore_opt(val)
    r["payload"] = len(p) - i - 1 if i < len(p) else 0
    return r


def oscore_opt(v):
    """RFC 8613 §6.1: bayrak baytı (n=PIV uzunluğu, k=kid var, h=kid context var)."""
    if not v:
        return "bos"
    fl = v[0]
    n, k, h = fl & 7, (fl >> 3) & 1, (fl >> 4) & 1
    i = 1
    piv = v[i:i + n].hex(); i += n
    if h:
        s = v[i]; i += 1 + s
    kid = v[i:].hex() if k else "-"
    return f"bayrak=0x{fl:02x} piv_len={n} piv={piv or '-'} kid={kid}"


DTLS_CT = {20: "CCS", 21: "alert", 22: "handshake", 23: "appdata"}


def dtls_records(p):
    out, i = [], 0
    while i + 13 <= len(p):
        ct = p[i]
        epoch = struct.unpack(">H", p[i + 3:i + 5])[0]
        ln = struct.unpack(">H", p[i + 11:i + 13])[0]
        hs = p[i + 13] if ct == 22 and epoch == 0 and ln else None
        out.append((DTLS_CT.get(ct, ct), epoch, ln, hs))
        i += 13 + ln
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("client_ip")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    rows, hs_types = [], Counter()
    for k, (ts, src, sp, dp, pl, wire) in enumerate(frames(a.pcap)):
        d = "istek" if src == a.client_ip else "yanit"
        if 5684 in (sp, dp):
            recs = dtls_records(pl)
            for ct, ep, ln, hs in recs:
                if hs is not None:
                    hs_types[(d, hs)] += 1
            print(f"{k:3d} {d:5s} wire={wire:4d} dtls=" +
                  ",".join(f"{ct}/e{ep}/{ln}" + (f"/hs{hs}" if hs is not None else "") for ct, ep, ln, hs in recs))
            rows.append((d, wire, None))
        else:
            c = coap(pl)
            if c is None:
                continue
            print(f"{k:3d} {d:5s} wire={wire:4d} {c['type']} {c['code']} mid={c['mid']} tkl={c['tkl']} "
                  f"opts=[{' '.join(c['opts'])}] yuk={c['payload']}" + (f" oscore({c['oscore']})" if c['oscore'] else ""))
            rows.append((d, wire, c))
        if a.limit and k + 1 >= a.limit:
            break
    if hs_types:
        print("el_sikisma_mesajlari (yon, hs_tipi: 1=ClientHello 2=ServerHello 3=HelloVerifyRequest "
              "12=ServerKeyExchange 14=ServerHelloDone 16=ClientKeyExchange):", dict(hs_types))


if __name__ == "__main__":
    main()
