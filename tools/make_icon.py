"""Render the LateralTrace logo (assets/logo.svg, assets/logo-small.svg) with Microsoft Edge in
headless mode and write:

  assets/LateralTrace.ico   multi-size Windows icon (16-64 px as 32-bit BMP, 256 px as PNG)
  docs/images/logo.png      512 px PNG for the README

Only needed when the logo changes; the build embeds assets/LateralTrace.ico (see build.rs).
Usage:  python tools/make_icon.py [--edge PATH]
"""
import argparse, os, struct, subprocess, sys, tempfile, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EDGE_DEFAULT = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]


def render(edge, svg_path, sizes, tmp):
    """Render the SVG at every size in one screenshot; return {size: rgba bytes}."""
    svg = open(svg_path, encoding="utf-8").read()
    svg = svg[svg.index("<svg"):]
    width = sum(sizes) + 10 * len(sizes) + 10
    height = max(sizes) + 20
    x, cells, pos = 10, [], {}
    for s in sizes:
        cell = svg.replace('width="256" height="256"', f'width="{s}" height="{s}"').replace('width="64" height="64"', f'width="{s}" height="{s}"')
        # unique gradient ids per copy
        cell = cell.replace('id="', f'id="s{s}').replace('url(#', f'url(#s{s}')
        cells.append(f'<div style="position:absolute;left:{x}px;top:10px;width:{s}px;height:{s}px">{cell}</div>')
        pos[s] = x
        x += s + 10
    html = os.path.join(tmp, "logo.html")
    with open(html, "w", encoding="utf-8") as fh:
        fh.write('<!DOCTYPE html><html><head><style>html,body{margin:0;background:transparent}svg{display:block}</style></head><body>' + "".join(cells) + "</body></html>")
    png = os.path.join(tmp, "shot.png")
    if os.path.exists(png):
        os.remove(png)
    subprocess.run([edge, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1", "--default-background-color=00000000",
                    f"--window-size={width},{height}", f"--screenshot={png}", "file:///" + html.replace("\\", "/")], check=True, capture_output=True, timeout=120)
    w, h, px = decode_png(open(png, "rb").read())
    out = {}
    for s in sizes:
        x0 = pos[s]
        rows = [px[(10 + r) * w * 4 + x0 * 4:(10 + r) * w * 4 + (x0 + s) * 4] for r in range(s)]
        out[s] = b"".join(rows)
    return out


def decode_png(data):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    i, idat, w = 8, b"", 0
    while i < len(data):
        ln, typ = struct.unpack(">I4s", data[i:i + 8])
        body = data[i + 8:i + 8 + ln]
        if typ == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
            assert depth == 8 and ctype in (2, 6) and interlace == 0, (depth, ctype, interlace)
        elif typ == b"IDAT":
            idat += body
        i += 12 + ln
    bpp = 4 if ctype == 6 else 3
    raw = zlib.decompress(idat)
    stride = w * bpp
    out = bytearray()
    prev = bytearray(stride)
    p = 0
    for _ in range(h):
        f = raw[p]; p += 1
        line = bytearray(raw[p:p + stride]); p += stride
        for x in range(stride):
            a = line[x - bpp] if x >= bpp else 0
            b = prev[x]
            c = prev[x - bpp] if x >= bpp else 0
            if f == 1: line[x] = (line[x] + a) & 255
            elif f == 2: line[x] = (line[x] + b) & 255
            elif f == 3: line[x] = (line[x] + ((a + b) >> 1)) & 255
            elif f == 4:
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                line[x] = (line[x] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        prev = line
        if bpp == 4:
            out += line
        else:
            for x in range(w):
                out += line[x * 3:x * 3 + 3] + b"\xff"
    return w, h, bytes(out)


def encode_png(w, h, rgba):
    raw = b"".join(b"\x00" + rgba[r * w * 4:(r + 1) * w * 4] for r in range(h))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def dib(s, rgba):
    hdr = struct.pack("<IiiHHIIiiII", 40, s, 2 * s, 1, 32, 0, s * s * 4, 0, 0, 0, 0)
    xor = bytearray()
    for r in range(s - 1, -1, -1):
        for x in range(s):
            R, G, B, A = rgba[(r * s + x) * 4:(r * s + x) * 4 + 4]
            xor += bytes((B, G, R, A))
    mstride = ((s + 31) // 32) * 4
    mask = bytearray()
    for r in range(s - 1, -1, -1):
        row = bytearray(mstride)
        for x in range(s):
            if rgba[(r * s + x) * 4 + 3] == 0:
                row[x // 8] |= 0x80 >> (x % 8)
        mask += row
    return hdr + bytes(xor) + bytes(mask)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--edge", default=next((p for p in EDGE_DEFAULT if os.path.exists(p)), None))
    a = ap.parse_args()
    if not a.edge:
        sys.exit("Microsoft Edge not found; pass --edge")
    tmp = tempfile.mkdtemp(prefix="lt_icon_")
    small = render(a.edge, os.path.join(ROOT, "assets", "logo-small.svg"), [16, 20, 24, 32, 40, 48], tmp)
    big = render(a.edge, os.path.join(ROOT, "assets", "logo.svg"), [64, 256, 512], tmp)
    images = [(s, dib(s, small[s])) for s in (16, 20, 24, 32, 40, 48)] + [(64, dib(64, big[64])), (256, encode_png(256, 256, big[256]))]
    ico = struct.pack("<HHH", 0, 1, len(images))
    off = 6 + 16 * len(images)
    blobs = b""
    for s, blob in images:
        ico += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(blob), off + len(blobs))
        blobs += blob
    with open(os.path.join(ROOT, "assets", "LateralTrace.ico"), "wb") as fh:
        fh.write(ico + blobs)
    os.makedirs(os.path.join(ROOT, "docs", "images"), exist_ok=True)
    with open(os.path.join(ROOT, "docs", "images", "logo.png"), "wb") as fh:
        fh.write(encode_png(512, 512, big[512]))
    print("wrote assets/LateralTrace.ico and docs/images/logo.png")


if __name__ == "__main__":
    main()
