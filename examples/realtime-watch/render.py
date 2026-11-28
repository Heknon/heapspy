"""Render heapspy-watch frames (--frames FILE) into a video of the live heap.

Each data frame is one watcher round: the top of the dominator tree (what
holds the memory), with what that round re-read, added and freed under each
node. The video plays the rounds at their real timestamps; between two
rounds, sizes and positions are interpolated and activity fades.

    python3 render.py frames.jsonl out.mp4 [--seconds 60] [--fps 30]

Needs Pillow and ffmpeg (libx264).
"""

import argparse
import colorsys
import hashlib
import json
import math
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1920, 1080
SS = 2  # supersampling
BG = (14, 17, 23)
FG = (230, 233, 240)
DIM = (130, 138, 152)
EDGE = (70, 78, 92)
ADD = (80, 220, 120)
FREE = (255, 90, 90)
READ = (255, 210, 90)

TYPE_COLORS = {
    "dict": (76, 154, 255),
    "list": (54, 179, 126),
    "str": (255, 171, 0),
    "tuple": (160, 112, 224),
    "int": (0, 184, 217),
    "float": (121, 226, 242),
    "module": (255, 116, 82),
    "type": (247, 141, 167),
    "function": (255, 196, 0),
    "code": (179, 186, 197),
    "frame": (179, 186, 197),
    "": (200, 200, 210),
}


def type_color(t):
    if t in TYPE_COLORS:
        return TYPE_COLORS[t]
    h = int(hashlib.md5(t.encode()).hexdigest()[:6], 16) / 0xFFFFFF
    r, g, b = colorsys.hls_to_rgb(h, 0.62, 0.65)
    return (int(r * 255), int(g * 255), int(b * 255))


def font(size, bold=False):
    names = (["Inter-Bold.otf", "InterDisplay-Bold.otf"] if bold else ["Inter-Regular.otf", "InterDisplay-Regular.otf"]) + ["DejaVuSans.ttf"]
    for n in names:
        for d in ("/usr/share/fonts/opentype/inter/", "/usr/share/fonts/truetype/dejavu/"):
            try:
                return ImageFont.truetype(d + n, size * SS)
            except OSError:
                pass
    return ImageFont.load_default()


def human(b):
    for unit in ("B", "KB", "MB", "GB"):
        if abs(b) < 1024 or unit == "GB":
            return f"{b:.0f} {unit}" if unit == "B" else f"{b:.1f} {unit}"
        b /= 1024


def count(n):
    if n >= 1e6:
        return f"{n / 1e6:.2f}M"
    if n >= 1e4:
        return f"{n / 1e3:.0f}k"
    if n >= 1e3:
        return f"{n / 1e3:.1f}k"
    return str(int(n))


# ---- layout ----------------------------------------------------------------

CX, CY = 1250, 560
RING = 118  # radius per tree level
HUB = 30


def node_radius(retained, total):
    """Grows with retained bytes, flattened so small holders stay visible
    next to big ones."""
    share = retained / max(total, 1)
    return max(3.0, min(62.0, 62 * share ** 0.4))


def layout(frame):
    """Radial tree: each node gets an angular wedge sized by the square root
    of its retained size among its siblings; depth sets the ring. Children
    are ordered by id so positions stay put as sizes change."""
    nodes = {n["id"]: n for n in frame["nodes"]}
    kids = {}
    for n in frame["nodes"]:
        if n["parent"] in nodes:
            kids.setdefault(n["parent"], []).append(n["id"])
    for k in kids.values():
        k.sort()
    total = nodes["root"]["retained"] if "root" in nodes else 1
    pos = {}

    def place(i, a0, a1, depth):
        a = (a0 + a1) / 2
        r = depth * RING
        pos[i] = (CX + r * math.cos(a), CY + r * math.sin(a), depth)
        ch = kids.get(i, [])
        if not ch:
            return
        ws = [max(nodes[c]["retained"], 1) ** 0.35 for c in ch]
        s = sum(ws)
        span = a1 - a0
        start = a0
        for c, w in zip(ch, ws):
            part = span * w / s
            place(c, start, start + part, depth + 1)
            start += part

    if "root" in nodes:
        place("root", -math.pi / 2, 3 * math.pi / 2, 0)
    return pos, nodes, total


# ---- drawing -----------------------------------------------------------------


class Renderer:
    def __init__(self, frames, seconds, fps, title, subtitle):
        self.frames = frames
        self.seconds = seconds
        self.fps = fps
        self.title = title
        self.subtitle = subtitle
        self.layouts = [layout(f) for f in frames]
        self.t0 = frames[0]["t"]
        # Play the rounds at their real pace, slowed or sped up so that they
        # fill the video; the HUD shows the real time and the rate.
        self.span = frames[-1]["t"] - self.t0
        self.rate = self.span / seconds if seconds else 1.0
        self.f_title = font(34, True)
        self.f_sub = font(19)
        self.f_lab = font(17, True)
        self.f_small = font(14)
        self.f_stat = font(26, True)
        self.f_statl = font(15)
        # Series for the timeline.
        self.series_t = [f["t"] - self.t0 for f in frames]
        self.series_obj = [f["objects"] for f in frames]
        leak = []
        for f in frames:
            v = next((n["retained"] for n in f["nodes"] if n["label"] == "LEAK"), None)
            leak.append(v)
        self.series_leak = leak

    def at(self, T):
        """Index of the last data frame at or before T (seconds from start)."""
        k = 0
        for i, f in enumerate(self.frames):
            if f["t"] - self.t0 <= T:
                k = i
        return k

    def draw(self, V):
        T = V * self.rate
        im = Image.new("RGB", (W * SS, H * SS), BG)
        d = ImageDraw.Draw(im, "RGBA")
        k = self.at(T)
        f = self.frames[k]
        pos, nodes, total = self.layouts[k]
        nxt = self.layouts[k + 1] if k + 1 < len(self.layouts) else None
        t_k = f["t"] - self.t0
        t_n = self.frames[k + 1]["t"] - self.t0 if nxt else t_k + 1
        u = min(1.0, max(0.0, (T - t_k) / max(t_n - t_k, 1e-6)))
        ease = u * u * (3 - 2 * u)
        since = T - t_k
        fade = math.exp(-since / 0.35)

        def P(i):
            x, y, dep = pos[i]
            if nxt and i in nxt[0]:
                x2, y2, _ = nxt[0][i]
                x, y = x + (x2 - x) * ease, y + (y2 - y) * ease
            return x, y

        def R(i):
            if i == "root":
                return HUB
            r = nodes[i]["retained"]
            if nxt and i in nxt[1]:
                r = r + (nxt[1][i]["retained"] - r) * ease
            return node_radius(r, total)

        def S(v):
            return v * SS

        # Rings.
        for dep in range(1, 6):
            rr = dep * RING
            d.ellipse([S(CX - rr), S(CY - rr), S(CX + rr), S(CY + rr)], outline=(28, 33, 42), width=SS)
        # Edges.
        for i, n in nodes.items():
            p = n["parent"]
            if p in pos and i in pos:
                (x1, y1), (x2, y2) = P(p), P(i)
                d.line([S(x1), S(y1), S(x2), S(y2)], fill=EDGE + (200,), width=max(1, int(1.2 * SS)))
        # Nodes, smallest last so they stay visible.
        mx = max([n["reread"] for n in nodes.values()] + [1])
        order = sorted(nodes, key=lambda i: -nodes[i]["retained"])
        for i in order:
            n = nodes[i]
            x, y = P(i)
            r = R(i)
            agg = ":" in i
            c = type_color(n["type_name"])
            if n["reread"] > 0:
                g = (0.35 + 0.65 * math.log1p(n["reread"]) / math.log1p(mx)) * fade
                gr = r + 6 + 10 * g
                d.ellipse([S(x - gr), S(y - gr), S(x + gr), S(y + gr)], fill=READ + (int(90 * g),))
            if n["added"] > 0:
                a = fade * min(1.0, 0.4 + math.log1p(n["added"]) / 8)
                gr = r + 4 + 14 * (1 - fade)
                d.ellipse([S(x - gr), S(y - gr), S(x + gr), S(y + gr)], outline=ADD + (int(255 * a),), width=3 * SS)
            if n["freed"] > 0:
                a = fade * min(1.0, 0.4 + math.log1p(n["freed"]) / 8)
                gr = r + 9 + 14 * (1 - fade)
                d.ellipse([S(x - gr), S(y - gr), S(x + gr), S(y + gr)], outline=FREE + (int(255 * a),), width=3 * SS)
            fill = c + ((150,) if agg else (235,))
            d.ellipse([S(x - r), S(y - r), S(x + r), S(y + r)], fill=fill,
                      outline=(255, 255, 255, 60 if agg else 110), width=SS)
        # Labels for the bigger or named nodes; the hub's label goes first.
        hx, hy = P("root") if "root" in pos else (CX, CY)
        placed = [(hx - HUB - 4, hy - HUB - 4, hx + 70, hy + HUB + 4)]
        # Named holders (CACHE, LEAK, ...) get their labels first.
        label_order = sorted(order, key=lambda i: (not (nodes[i]["label"] and ":" not in i), -nodes[i]["retained"]))
        for i in label_order:
            n = nodes[i]
            r = R(i)
            named = bool(n["label"]) and ":" not in i
            if i == "root" or (r < 9 and not named) or (r < 5):
                continue
            x, y = P(i)
            name = n["label"] or n["type_name"]
            if len(name) > 34:
                name = name[:33] + "…"
            line2 = human(n["retained"]) + ("" if ":" in i else f" · {n['type_name']}")
            tx, ty = x + r + 6, y - 11
            box = (tx, ty, tx + 9 * max(len(name), len(line2)), ty + 36)
            if any(not (box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3]) for b in placed):
                continue
            placed.append(box)
            d.text((S(tx), S(ty)), name, font=self.f_lab, fill=FG)
            d.text((S(tx), S(ty + 19)), line2, font=self.f_small, fill=DIM)
            act = []
            if n["added"]:
                act.append((f"+{count(n['added'])}", ADD))
            if n["freed"]:
                act.append((f"−{count(n['freed'])}", FREE))
            ax = tx + 9 * len(line2) + 8
            for txt, col in act:
                d.text((S(ax), S(ty + 19)), txt, font=self.f_small, fill=col + (int(255 * max(fade, 0.35)),))
                ax += 9 * len(txt) + 6
        # Centre label.
        if "root" in pos:
            x, y = P("root")
            d.text((S(x), S(y - 8)), "heap", font=self.f_small, fill=(20, 24, 32), anchor="mm")
            d.text((S(x), S(y + 9)), human(total).replace(" ", "\u2009"), font=self.f_small, fill=(20, 24, 32), anchor="mm")

        self.hud(d, f, T)
        return im.resize((W, H), Image.LANCZOS)

    def hud(self, d, f, T):
        def S(v):
            return v * SS

        d.text((S(48), S(36)), self.title, font=self.f_title, fill=FG)
        d.text((S(48), S(84)), self.subtitle, font=self.f_sub, fill=DIM)
        heap_pages = max(f["heap_pages"], 1)
        rows = [
            ("objects in the graph", count(f["objects"])),
            ("pages changed this round", f"{f['dirty_pages']:,}  ({100 * f['dirty_pages'] / heap_pages:.2f}%)"),
            ("objects re-read", count(f["reparsed"])),
            ("added / freed", f"+{count(f['added'])} / −{count(f['freed'])}"),
            ("read from the process", human(f["bytes_read"])),
            ("round took", f"{f['round_ms']:.0f} ms"),
            ("round", f"{f['round']}  (t = {T + self.t0:4.1f} s since the watch began)"),
        ]
        y = 150
        for label, val in rows:
            d.text((S(48), S(y)), val, font=self.f_stat, fill=FG)
            d.text((S(48), S(y + 32)), label, font=self.f_statl, fill=DIM)
            y += 72
        if abs(self.rate - 1) > 0.02:
            d.text((S(48), S(H - 258)), f"played at {self.rate:.2f}\u00d7 real time", font=self.f_small, fill=DIM)
        age = f["round"] - f["dom_round"]
        note = (f"retained sizes from the dominator tree of round {f['dom_round']}"
                + (f" ({age} rounds ago) + bytes added/freed since" if age else ""))
        d.text((S(48), S(y + 6)), note, font=self.f_small, fill=DIM)
        # Legend.
        ly = H - 200
        for col, txt in ((READ, "re-read this round"), (ADD, "objects added"), (FREE, "objects freed")):
            d.ellipse([S(48), S(ly), S(62), S(ly + 14)], fill=col)
            d.text((S(72), S(ly - 3)), txt, font=self.f_small, fill=DIM)
            ly += 24
        d.text((S(48), S(ly + 4)), "circle size grows with retained bytes · colour = type · lines = dominator tree",
               font=self.f_small, fill=DIM)
        # Timeline: objects and the leaking list's size.
        x0, x1, y0, y1 = 48, 560, H - 70, H - 30
        d.rectangle([S(x0), S(y0), S(x1), S(y1)], outline=(40, 46, 58), width=SS)
        span = max(self.span, 1e-6)

        def series(vals, col):
            pts = [(t, v) for t, v in zip(self.series_t, vals) if v is not None and t <= T]
            all_v = [v for v in vals if v is not None]
            if len(pts) < 2 or not all_v:
                return
            lo, hi = min(all_v), max(all_v)
            hi = hi if hi > lo else lo + 1
            xy = [(S(x0 + (x1 - x0) * t / span), S(y1 - 4 - (y1 - y0 - 8) * (v - lo) / (hi - lo))) for t, v in pts]
            d.line(xy, fill=col, width=2 * SS)

        series(self.series_obj, (76, 154, 255))
        series(self.series_leak, FREE)
        cx = x0 + (x1 - x0) * min(T / span, 1)
        d.line([S(cx), S(y0), S(cx), S(y1)], fill=(255, 255, 255, 90), width=SS)
        d.text((S(x0), S(y0 - 22)), "objects", font=self.f_small, fill=(76, 154, 255))
        d.text((S(x0 + 80), S(y0 - 22)), "LEAK list retained", font=self.f_small, fill=FREE)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("frames")
    ap.add_argument("out")
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--title", default="heapspy · live CPython heap")
    ap.add_argument("--subtitle", default="")
    ap.add_argument("--still", type=float, default=None, help="write one PNG at this time instead")
    ap.add_argument("--from-s", type=float, default=0, help="render only from this time (for parallel segments)")
    ap.add_argument("--to-s", type=float, default=None, help="render only up to this time")
    a = ap.parse_args()
    frames = [json.loads(line) for line in open(a.frames)]
    if not frames:
        sys.exit("no frames")
    r = Renderer(frames, a.seconds, a.fps, a.title, a.subtitle)
    if a.still is not None:
        r.draw(a.still).save(a.out)
        return
    ff = subprocess.Popen(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
         "-s", f"{W}x{H}", "-r", str(a.fps), "-i", "-", "-c:v", "libx264", "-preset", "slow",
         "-crf", "20", "-pix_fmt", "yuv420p", "-movflags", "+faststart", a.out],
        stdin=subprocess.PIPE)
    i0 = int(a.from_s * a.fps)
    n = int((a.to_s if a.to_s is not None else a.seconds) * a.fps)
    for i in range(i0, n):
        ff.stdin.write(r.draw(i / a.fps).tobytes())
        if i % (a.fps * 5) == 0:
            print(f"{i / a.fps:.0f}s", file=sys.stderr, flush=True)
    ff.stdin.close()
    ff.wait()


if __name__ == "__main__":
    main()
