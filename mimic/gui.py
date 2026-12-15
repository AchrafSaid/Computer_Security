import hashlib
import os
import queue
import random
import socket
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

from . import audio
from . import netscan
from . import pcap
from . import wifi
from .keys import passphrase_warning
from .peer import DEFAULT_PORT, Peer, VoiceMessage
from .relay import MODES, InspectionRelay, shannon_entropy

APP_NAME = "Nyx"

# "Synth console": a deep violet-black canvas, one magenta accent, mono readouts.
C = {"bg": "#0c0a12", "panel": "#15121d", "field": "#1c1828", "line": "#2b2440",
     "border": "#2b2440", "hover": "#241e35", "track": "#332b4a", "fg": "#ece9f5",
     "secondary": "#a79ec0", "muted": "#716a88", "faint": "#473f5e", "ink": "#0c0a12",
     "card": "#15121d"}
ACCENT = "#b26bff"
GOOD, BAD, WARN, MUTED = "#3ce0c6", "#ff5c8a", "#ffb84d", C["muted"]
ACCENTS = {"peer": ACCENT, "relay": ACCENT, "lab": ACCENT}
MAC = sys.platform == "darwin"
WIN = sys.platform == "win32"
_UI_PREFS = ("Bahnschrift", "Corbel", "Candara", "Segoe UI")
_MONO_PREFS = ("Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Consolas", "Menlo", "Courier New")
MONO = ("Cascadia Mono", 10) if WIN else ("Menlo", 12)
F = {}


def _mix(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(a, b))


def _dpi_aware() -> None:
    if WIN:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


def _pick_family(root, prefs, fallback):
    """First installed family from prefs, else the system fallback."""
    try:
        have = {f.lower() for f in tkfont.families(root)}
    except Exception:
        have = set()
    for p in prefs:
        if p.lower() in have:
            return p
    return fallback


def apply_theme(root) -> None:
    sysfam = tkfont.nametofont("TkDefaultFont").actual("family")
    fam = _pick_family(root, _UI_PREFS, sysfam)
    monofam = _pick_family(root, _MONO_PREFS, MONO[0])
    base = 12 if MAC else 10
    ms = MONO[1]
    F.update(base=(fam, base), small=(fam, base - 1), bold=(fam, base, "bold"),
             cap=(fam, base - 2), mono_cap=(monofam, base - 2), tab=(fam, base), section=(fam, base - 1, "bold"),
             head=(fam, base + 6, "bold"), word=(fam, base + 7, "bold"),
             value=(monofam, base + 5), timer=(monofam, base + 14),
             mono=(monofam, ms), mono_small=(monofam, ms - 1))
    st = ttk.Style(root)
    st.theme_use("clam")
    root.configure(bg=C["bg"])
    st.configure(".", background=C["bg"], foreground=C["fg"], fieldbackground=C["field"],
                 bordercolor=C["line"], lightcolor=C["field"], darkcolor=C["field"],
                 troughcolor=C["field"], focuscolor=C["hover"], selectbackground=_mix(ACCENT, C["bg"], 0.6),
                 selectforeground=C["fg"], insertcolor=ACCENT, arrowcolor=C["secondary"], font=F["base"])
    st.configure("TFrame", background=C["bg"])
    st.configure("Panel.TFrame", background=C["panel"])
    st.configure("TLabel", background=C["bg"], foreground=C["fg"])
    st.configure("Dim.TLabel", background=C["bg"], foreground=C["muted"], font=F["cap"])
    st.configure("Panel.TLabel", background=C["panel"], foreground=C["fg"])
    st.configure("Cap.TLabel", background=C["panel"], foreground=C["muted"], font=F["cap"])
    st.configure("SecHead.TLabel", background=C["panel"], foreground=C["muted"], font=F["mono_cap"])
    st.configure("SecChevron.TLabel", background=C["panel"], foreground=ACCENT, font=F["mono_cap"])
    st.configure("PanelMuted.TLabel", background=C["panel"], foreground=C["muted"], font=F["small"])
    st.configure("Timer.TLabel", background=C["panel"], foreground=C["fg"], font=F["timer"])
    st.configure("TButton", background=C["panel"], foreground=C["secondary"], padding=(15, 7),
                 relief="flat", bordercolor=C["line"], lightcolor=C["line"], darkcolor=C["line"])
    st.map("TButton", background=[("disabled", C["panel"]), ("pressed", C["hover"]), ("active", C["hover"])],
           foreground=[("disabled", C["faint"]), ("active", C["fg"])],
           bordercolor=[("active", C["faint"])], lightcolor=[("active", C["faint"])],
           darkcolor=[("active", C["faint"])])
    st.configure("TEntry", padding=7, fieldbackground=C["field"], lightcolor=C["line"], darkcolor=C["line"])
    st.map("TEntry", fieldbackground=[("disabled", C["panel"])], foreground=[("disabled", C["faint"])],
           bordercolor=[("disabled", C["line"])])
    st.configure("Vertical.TScrollbar", background=C["field"], troughcolor=C["panel"],
                 bordercolor=C["panel"], lightcolor=C["field"], darkcolor=C["field"],
                 arrowcolor=C["muted"], relief="flat", gripcount=0)
    st.map("Vertical.TScrollbar", background=[("active", C["hover"])])
    for opt, val in (("*Listbox.background", C["field"]), ("*Listbox.foreground", C["fg"]),
                     ("*Listbox.selectBackground", _mix(ACCENT, C["bg"], 0.55)),
                     ("*Listbox.selectForeground", C["ink"]),
                     ("*Listbox.relief", "flat"), ("*Listbox.borderWidth", 0),
                     ("*Listbox.highlightThickness", 0), ("*Listbox.activeStyle", "none"),
                     ("*Text.background", C["field"]), ("*Text.foreground", C["fg"]),
                     ("*Text.insertBackground", C["fg"]), ("*Text.relief", "flat"),
                     ("*Text.borderWidth", 0), ("*Text.highlightThickness", 0),
                     ("*Text.selectBackground", _mix(ACCENT, C["bg"], 0.55)),
                     ("*Toplevel.background", C["bg"])):
        root.option_add(opt, val)
    st.configure("TCombobox", fieldbackground=C["field"], background=C["panel"],
                 foreground=C["fg"], arrowcolor=C["secondary"], bordercolor=C["line"],
                 lightcolor=C["line"], darkcolor=C["line"], padding=(8, 5))
    st.map("TCombobox", fieldbackground=[("readonly", C["field"])],
           foreground=[("readonly", C["fg"]), ("disabled", C["faint"])],
           selectbackground=[("readonly", C["field"])],
           selectforeground=[("readonly", C["fg"])],
           bordercolor=[("focus", C["faint"])])


def _accent_styles(root, key: str) -> str:
    acc = ACCENTS[key]
    st = ttk.Style(root)
    k = key.capitalize()
    st.configure(f"{k}.Accent.TButton", background=acc, foreground=C["ink"], font=F["bold"], padding=(18, 8),
                 relief="flat", borderwidth=0, bordercolor=acc, lightcolor=acc, darkcolor=acc, focuscolor=acc)
    ah = _mix(acc, "#ffffff", 0.16)
    st.map(f"{k}.Accent.TButton", background=[("disabled", C["panel"]), ("pressed", _mix(acc, "#000000", 0.12)),
                                              ("active", ah)],
           foreground=[("disabled", C["faint"])], bordercolor=[("active", ah)],
           lightcolor=[("disabled", C["line"]), ("active", ah)], darkcolor=[("disabled", C["line"]), ("active", ah)])
    st.configure(f"{k}.Danger.TButton", background=C["panel"], foreground=BAD, font=F["bold"], padding=(18, 8),
                 relief="flat", borderwidth=0, bordercolor=BAD, lightcolor=BAD, darkcolor=BAD, focuscolor=BAD)
    st.map(f"{k}.Danger.TButton", background=[("pressed", C["hover"]), ("active", _mix(BAD, C["bg"], 0.8))],
           foreground=[("disabled", C["faint"])])
    done = _mix(acc, C["bg"], 0.5)
    st.configure(f"{k}.Done.TButton", background=C["panel"], foreground=acc, font=F["bold"],
                 padding=(15, 7), relief="flat", borderwidth=1, bordercolor=done,
                 lightcolor=done, darkcolor=done, focuscolor=C["panel"])
    st.map(f"{k}.Done.TButton", foreground=[("disabled", acc), ("active", acc)],
           background=[("disabled", C["panel"]), ("active", C["panel"])])
    st.configure(f"{k}.Seg.Toolbutton", background=C["field"], foreground=C["secondary"], padding=(16, 7),
                 anchor="center", relief="flat", borderwidth=0, bordercolor=C["line"],
                 lightcolor=C["line"], darkcolor=C["line"])
    st.map(f"{k}.Seg.Toolbutton", background=[("selected", acc), ("active", C["hover"])],
           foreground=[("selected", C["ink"])], bordercolor=[("selected", acc)],
           lightcolor=[("selected", acc)], darkcolor=[("selected", acc)])
    st.configure(f"{k}.TEntry", fieldbackground=C["field"], padding=7, bordercolor=C["line"],
                 lightcolor=C["line"], darkcolor=C["line"])
    st.map(f"{k}.TEntry", bordercolor=[("focus", acc), ("disabled", C["line"])],
           lightcolor=[("focus", acc)], darkcolor=[("focus", acc)],
           fieldbackground=[("disabled", C["panel"])], foreground=[("disabled", C["faint"])])
    st.configure(f"{k}.TCheckbutton", background=C["panel"], foreground=C["muted"], font=F["cap"],
                 indicatorcolor=C["field"], indicatorbackground=C["field"])
    st.map(f"{k}.TCheckbutton", indicatorcolor=[("selected", acc)], background=[("active", C["panel"])])
    return k


class _ScrolledText(scrolledtext.ScrolledText):
    def __init__(self, master=None, **kw):
        kw.setdefault("padx", 12)
        kw.setdefault("pady", 8)
        super().__init__(master, **kw)
        self.vbar.destroy()
        self.vbar = ttk.Scrollbar(self.frame, orient="vertical", command=self.yview)
        self.vbar.pack(side="right", fill="y", before=self._w)
        self.configure(yscrollcommand=self.vbar.set)
        self.frame.configure(bg=C["field"])


def _round_rect(cv, x1, y1, x2, y2, r, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return cv.create_polygon(pts, smooth=True, **kw)


class StatusDot(tk.Frame):
    """Status shown top-right in the header; keeps the .set(text, colour) API."""

    def __init__(self, master):
        super().__init__(master, bg=C["bg"])
        self.lbl = tk.Label(self, text="idle", bg=C["bg"], fg=C["muted"], font=F["mono_small"])
        self.lbl.pack(side="right")
        self.cv = tk.Canvas(self, width=10, height=10, bg=C["bg"], highlightthickness=0, bd=0)
        self.cv.pack(side="right", padx=(0, 9), pady=(2, 0))
        self._o = self.cv.create_oval(1, 1, 9, 9, fill=MUTED, outline="")

    def set(self, text: str, colour: str) -> None:
        self.cv.itemconfigure(self._o, fill=colour)
        self.lbl.configure(text=text, fg=C["muted"] if colour == MUTED else C["fg"])


class Waveform(tk.Canvas):
    """Live scrolling waveform; drop-in for the old meter via .set(level)."""

    def __init__(self, master, accent, bg=None, width=236, height=44):
        bg = bg or C["panel"]
        super().__init__(master, width=width, height=height, bg=bg, highlightthickness=0, bd=0)
        self.accent, self.w, self.h = accent, width, height
        self.n = width // 5
        self.hist = [0.0] * self.n
        self.set(0)

    def set(self, level: float) -> None:
        level = max(0.0, min(1.0, level))
        if level <= 0.0:
            self.hist = [0.0] * self.n
        else:
            self.hist = self.hist[1:] + [level]
        self.delete("all")
        mid = self.h / 2
        for i, l in enumerate(self.hist):
            x = i * 5 + 3
            if l <= 0.02:
                self.create_oval(x - 1, mid - 1, x + 1, mid + 1, fill=C["track"], outline="")
                continue
            hgt = max(3, l * (self.h - 10))
            col = BAD if l >= 0.85 else _mix(self.accent, "#ffffff", min(0.45, l * 0.6))
            self.create_line(x, mid - hgt / 2, x, mid + hgt / 2, width=3, capstyle="round", fill=col)


class RecordButton(tk.Canvas):
    """A tap-to-record disc. Accepts .configure(text/style/state) so the peer's
    record logic drives it unchanged (Danger style or a 'Stop' label => recording)."""

    def __init__(self, master, command, size=64, bg=None):
        bg = bg or C["panel"]
        super().__init__(master, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
        self.size, self.command, self._state, self.recording = size, command, "normal", False
        self.bind("<Button-1>", self._click)
        self._draw()

    def _click(self, _e):
        if self._state != "disabled" and self.command:
            self.command()

    def configure(self, **kw):
        if not kw:
            return super().configure()
        if "command" in kw:
            self.command = kw.pop("command")
        if "state" in kw:
            self._state = kw.pop("state")
        if "style" in kw:
            self.recording = "Danger" in str(kw.pop("style"))
        if "text" in kw:
            t = str(kw.pop("text"))
            if "Stop" in t:
                self.recording = True
            elif "Record" in t:
                self.recording = False
        kw.pop("width", None)
        self._draw()
        if kw:
            return super().configure(**kw)

    config = configure

    def _draw(self):
        self.delete("all")
        s = self.size
        c = s / 2
        r = s / 2 - 3
        disabled = self._state == "disabled"
        colour = C["faint"] if disabled else (BAD if self.recording else ACCENT)
        self.create_oval(c - r, c - r, c + r, c + r, outline=colour, width=2)
        if self.recording:
            q = s * 0.18
            _round_rect(self, c - q, c - q, c + q, c + q, 4, fill=colour, outline="")
        else:
            ir = s * 0.26
            self.create_oval(c - ir, c - ir, c + ir, c + ir, fill=colour, outline="")


class SegMeter(tk.Canvas):
    """Segmented progress strip: filled blocks glow, the leading block breathes."""

    def __init__(self, master, bg=None, n=28, height=12, gap=3):
        bg = bg or C["panel"]
        super().__init__(master, height=height, bg=bg, highlightthickness=0, bd=0)
        self.n, self.gap, self.h = n, gap, height
        self._frac, self._color = 0.0, ACCENT
        self._phase, self._dir = 0.0, 1
        self.bind("<Configure>", lambda e: self._draw())
        self._animate()

    def set(self, frac: float, color: str) -> None:
        self._frac = max(0.0, min(1.0, frac))
        self._color = color
        self._draw()

    def _draw(self):
        self.delete("all")
        w = self.winfo_width() or 1
        seg = (w - self.gap * (self.n - 1)) / self.n
        if seg <= 0:
            return
        lit = self._frac * self.n
        for i in range(self.n):
            x0 = i * (seg + self.gap)
            if i < int(lit):
                col = self._color
            elif i < lit:
                col = _mix(C["track"], self._color, 0.3 + 0.7 * self._phase)
            else:
                col = C["track"]
            _round_rect(self, x0, 1, x0 + seg, self.h - 1, 2, fill=col, outline="")

    def _animate(self):
        try:
            self._phase += 0.12 * self._dir
            if self._phase >= 1:
                self._phase, self._dir = 1.0, -1
            elif self._phase <= 0:
                self._phase, self._dir = 0.0, 1
            self._draw()
            self.after(70, self._animate)
        except tk.TclError:
            pass


class DigitLock(tk.Canvas):
    """A row of digit cells for a numeric PIN crack; cells spin, then lock in."""

    def __init__(self, master, bg=None, cells=5, cw=34, ch=46, gap=9):
        self.bg = bg or C["panel"]
        self.cw, self.ch, self.gap, self.cells = cw, ch, gap, cells
        super().__init__(master, width=self._span(cells), height=ch, bg=self.bg,
                         highlightthickness=0, bd=0)
        self._text, self._color, self._locked = "0" * cells, WARN, False
        self._draw()

    def _span(self, cells):
        return cells * self.cw + (cells - 1) * self.gap

    def set_cells(self, n):
        if n != self.cells and n > 0:
            self.cells = n
            self.configure(width=self._span(n))

    def spin(self, color=None):
        self._locked = False
        if color:
            self._color = color
        self._text = "".join(str(random.randint(0, 9)) for _ in range(self.cells))
        self._draw()

    def lock(self, text, color):
        self._locked, self._color = True, color
        self._text = (text or "").rjust(self.cells, "0")[-self.cells:]
        self._draw()

    def fill_char(self, ch, color):
        self._locked, self._color = True, color
        self._text = (ch or "·") * self.cells
        self._draw()

    def _draw(self):
        self.delete("all")
        for i in range(self.cells):
            x0 = i * (self.cw + self.gap)
            x1 = x0 + self.cw
            edge = self._color if self._locked else C["line"]
            face = _mix(self.bg, self._color, 0.14) if self._locked else C["field"]
            _round_rect(self, x0, 0, x1, self.ch, 6, fill=face, outline=edge, width=1)
            d = self._text[i] if i < len(self._text) else "0"
            self.create_text((x0 + x1) / 2, self.ch / 2, text=d, fill=self._color, font=F["value"])


def _group(master, title=None, fill="x", expand=False, pady=(0, 12), pad=(20, 12), side="top"):
    f = tk.Frame(master, bg=C["panel"], highlightthickness=0, bd=0)
    f.pack(side=side, fill=fill, expand=expand, pady=pady)
    inner = ttk.Frame(f, style="Panel.TFrame", padding=pad)
    inner.pack(fill="both", expand=True)
    if title:
        hdr = ttk.Frame(inner, style="Panel.TFrame")
        hdr.pack(anchor="w", pady=(0, 8))
        ttk.Label(hdr, text="▸", style="SecChevron.TLabel").pack(side="left", padx=(0, 7))
        ttk.Label(hdr, text=title.upper(), style="SecHead.TLabel").pack(side="left")
    return inner


def _field(parent, label):
    cell = ttk.Frame(parent, style="Panel.TFrame")
    ttk.Label(cell, text=label, style="Cap.TLabel").pack(anchor="w", pady=(0, 5))
    return cell


class Console:
    """Header (wordmark + status) · horizontal tabs · switchable body · a log."""

    def __init__(self, app, root, subtitle, maxw=820):
        self.app = app
        self.views, self.tabs, self._titles = {}, {}, {}
        self.active = None
        root.configure(bg=C["bg"])
        root.minsize(maxw + 72, 560)
        outer = tk.Frame(root, bg=C["bg"])
        outer.pack(fill="both", expand=True)

        # Everything lives in one fixed-width column, centred in the window.
        holder = tk.Frame(outer, bg=C["bg"])
        holder.pack(fill="both", expand=True)
        holder.grid_rowconfigure(0, weight=1)
        holder.grid_columnconfigure(0, weight=1)
        holder.grid_columnconfigure(1, minsize=maxw, weight=0)
        holder.grid_columnconfigure(2, weight=1)
        page = tk.Frame(holder, bg=C["bg"])
        page.grid(row=0, column=1, sticky="nsew")

        # Header: a centred wordmark + subtitle + status dot (never top-left).
        hd = tk.Frame(page, bg=C["bg"])
        hd.pack(fill="x", pady=(22, 0))
        brand = tk.Frame(hd, bg=C["bg"])
        brand.pack()
        tk.Label(brand, text=APP_NAME.upper(), bg=C["bg"], fg=ACCENT, font=F["word"]).pack(side="left")
        self.cursor = tk.Label(brand, text="▍", bg=C["bg"], fg=ACCENT, font=F["word"])
        self.cursor.pack(side="left", padx=(5, 0))
        tk.Label(hd, text=subtitle, bg=C["bg"], fg=C["muted"], font=F["cap"]).pack(pady=(4, 0))
        self.status = StatusDot(hd)
        self.status.pack(pady=(11, 0))
        self._pulse, self._pulse_dir = 0.0, 1
        self._blink()

        # Centred tab row.
        self.tabwrap = tk.Frame(page, bg=C["bg"])
        self.tabwrap.pack(fill="x", pady=(20, 0))
        self.tabrow = tk.Frame(self.tabwrap, bg=C["bg"])
        self.tabrow.pack()
        tk.Frame(page, bg=C["line"], height=1).pack(fill="x", pady=(12, 0))

        wrap = tk.Frame(page, bg=C["bg"])
        wrap.pack(fill="both", expand=True, pady=(16, 18))
        self.titlbl = tk.Label(wrap, text="", bg=C["bg"], fg=C["fg"], font=F["head"])
        self.titlbl.pack(pady=(0, 12))
        logp = _group(wrap, "Activity", side="bottom", pady=(10, 0))
        self.log = app._make_log(logp, height=3)
        self.log.pack(fill="both", expand=True)
        self.body = tk.Frame(wrap, bg=C["bg"])
        self.body.pack(side="top", fill="both", expand=True)
        self.body.grid_rowconfigure(0, weight=1)
        self.body.grid_columnconfigure(0, weight=1)

    def _blink(self):
        try:
            self._pulse += 0.09 * self._pulse_dir
            if self._pulse >= 1.0:
                self._pulse, self._pulse_dir = 1.0, -1
            elif self._pulse <= 0.0:
                self._pulse, self._pulse_dir = 0.0, 1
            self.cursor.configure(fg=_mix(C["bg"], ACCENT, 0.2 + 0.8 * self._pulse))
            self.cursor.after(55, self._blink)
        except tk.TclError:
            pass

    def add_view(self, name, title):
        f = tk.Frame(self.body, bg=C["bg"])
        f.grid(row=0, column=0, sticky="nsew")
        self.views[name] = f
        self._titles[name] = title
        return f

    def add_tab(self, name, label):
        wrap = tk.Frame(self.tabrow, bg=C["bg"], cursor="hand2")
        wrap.pack(side="left", padx=14)
        lbl = tk.Label(wrap, text=label, bg=C["bg"], fg=C["muted"], font=F["tab"])
        lbl.pack()
        bar = tk.Frame(wrap, bg=C["bg"], height=2)
        bar.pack(fill="x", pady=(7, 0))
        for w in (wrap, lbl):
            w.bind("<Button-1>", lambda e, n=name: self.show(n))
        self.tabs[name] = (lbl, bar)

    def show(self, name):
        self.views[name].tkraise()
        self.active = name
        self.titlbl.configure(text=self._titles.get(name, name))
        for n, (lbl, bar) in self.tabs.items():
            on = n == name
            lbl.configure(fg=C["fg"] if on else C["muted"])
            bar.configure(bg=ACCENT if on else C["bg"])


def _listbox(master, height):
    wrap = tk.Frame(master, bg=C["field"])
    lb = tk.Listbox(wrap, height=height, font=F["mono_small"])
    lb.pack(side="left", fill="both", expand=True, padx=(12, 0), pady=8)
    sb = ttk.Scrollbar(wrap, orient="vertical", command=lb.yview)
    sb.pack(side="right", fill="y")
    lb.configure(yscrollcommand=sb.set)
    return wrap, lb


def make_root() -> tk.Tk:
    _dpi_aware()
    root = tk.Tk()
    apply_theme(root)
    return root


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


class _QueuedApp:
    ALERT = ("SECURITY ALERT", "failed", "error", "Error", "refused", "rejected")
    OK = ("Secure session", "verified", "Sent voice", "Received voice", "listening on", "Listening on")

    def __init__(self, root: tk.Tk):
        self.root = root
        self.q: "queue.Queue" = queue.Queue()
        root.configure(bg=C["bg"])
        root.after(100, self._drain)

    def post(self, fn, *args):
        self.q.put((fn, args))

    def _drain(self):
        try:
            while True:
                fn, args = self.q.get_nowait()
                fn(*args)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _make_log(self, parent, height=8):
        log = _ScrolledText(parent, height=height, state="disabled", font=F["mono_small"], wrap="word")
        log.tag_configure("ts", foreground=C["muted"])
        log.tag_configure("alert", foreground=BAD)
        log.tag_configure("ok", foreground=GOOD)
        log.tag_configure("warn", foreground=WARN)
        log.tag_configure("dim", foreground=C["muted"])
        return log

    def _append(self, widget, text):
        if any(k in text for k in self.ALERT):
            tag = "alert"
        elif "WARNING" in text or "TEST:" in text:
            tag = "warn"
        elif any(k in text for k in self.OK):
            tag = "ok"
        elif text.startswith("  ") or "DATA seq=" in text:
            tag = "dim"
        else:
            tag = ""
        widget.configure(state="normal")
        widget.insert("end", time.strftime("%H:%M:%S  "), ("ts",))
        widget.insert("end", text + "\n", (tag,) if tag else ())
        widget.see("end")
        widget.configure(state="disabled")


class PeerApp(_QueuedApp):
    PORTS = {"listen": str(DEFAULT_PORT + 1), "connect": str(DEFAULT_PORT)}

    def __init__(self, root: tk.Tk):
        super().__init__(root)
        root.title(f"{APP_NAME} — Peer")
        self.k = _accent_styles(root, "peer")
        self.accent = ACCENTS["peer"]
        self.peer = None
        self.recorder = audio.Recorder()
        self.player = audio.StreamPlayer()
        self.in_call = False
        self._heard_peer = False      # has the other side's call audio started arriving?
        self.rec_start = None
        self.received = []
        os.makedirs("received", exist_ok=True)
        self._build()

    def _build(self):
        k = self.k
        self.shell = Console(self, self.root, f"peer · {local_ip()}", maxw=720)
        self.pill = self.shell.status
        self.pill.set("not connected", MUTED)
        self.log = self.shell.log
        self.shell.add_tab("connect", "Connect")
        self.shell.add_tab("voice", "Voice")
        self._build_connect(self.shell.add_view("connect", "Connection"), k)
        self._build_voice(self.shell.add_view("voice", "Voice messages"), k)
        self.shell.show("connect")
        self.root.update_idletasks()
        h = max(min(self.root.winfo_reqheight(), self.root.winfo_screenheight() - 130), 600)
        x = max((self.root.winfo_screenwidth() - 820) // 2, 0)
        self.root.geometry(f"820x{h}+{x}+40")
        self.root.protocol("WM_DELETE_WINDOW", self.quit)

    def _build_connect(self, parent, k):
        inner = _group(parent, "Session")
        self.name = tk.StringVar(value=socket.gethostname().split(".")[0])
        self.role = tk.StringVar(value="listen")
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value=self.PORTS["listen"])
        self.passphrase = tk.StringVar()
        self.show_pass = tk.BooleanVar(value=False)

        rc = ttk.Frame(inner, style="Panel.TFrame")
        rc.pack(fill="x", pady=(0, 14))
        ttk.Label(rc, text="ROLE", style="Cap.TLabel").pack(anchor="w", pady=(0, 6))
        seg = ttk.Frame(rc, style="Panel.TFrame")
        seg.pack(anchor="w")
        for text, value in (("Listen · destination", "listen"), ("Connect · source", "connect")):
            ttk.Radiobutton(seg, text=text, value=value, variable=self.role, style=f"{k}.Seg.Toolbutton",
                            command=self._role_changed).pack(side="left", padx=(0, 8))

        r1 = ttk.Frame(inner, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 14))
        nb = _field(r1, "NAME")
        nb.pack(side="left")
        ttk.Entry(nb, textvariable=self.name, style=f"{k}.TEntry", width=20).pack(anchor="w")
        pb = _field(r1, "PORT")
        pb.pack(side="left", padx=(18, 0))
        ttk.Entry(pb, textvariable=self.port, style=f"{k}.TEntry", width=8).pack(anchor="w")

        ipb = _field(inner, "PEER / RELAY IP")
        ipb.pack(fill="x", pady=(0, 2))
        self.host_entry = ttk.Entry(ipb, textvariable=self.host, style=f"{k}.TEntry", width=24)
        self.host_entry.pack(anchor="w")
        self.host_hint = ttk.Label(inner, text="", style="PanelMuted.TLabel")
        self.host_hint.pack(anchor="w", pady=(0, 14))

        pinb = _field(inner, "SHARED PIN")
        pinb.pack(fill="x")
        pinrow = ttk.Frame(pinb, style="Panel.TFrame")
        pinrow.pack(fill="x")
        self.pass_entry = ttk.Entry(pinrow, textvariable=self.passphrase, style=f"{k}.TEntry", show="•", width=30)
        self.pass_entry.pack(side="left")
        ttk.Checkbutton(pinrow, text="show", variable=self.show_pass, style=f"{k}.TCheckbutton",
                        command=lambda: self.pass_entry.configure(show="" if self.show_pass.get() else "•")
                        ).pack(side="left", padx=(12, 0))

        sb = ttk.Frame(inner, style="Panel.TFrame")
        sb.pack(fill="x", pady=(16, 0))
        self.start_btn = ttk.Button(sb, text="Start session", style=f"{k}.Accent.TButton", command=self.start)
        self.start_btn.pack(side="left")
        self._role_changed()

        enc = _group(parent, "Encryption")
        ttk.Label(enc, text="Shared PIN → PBKDF2 key stretching → AES-256-GCM (one authenticated cipher)",
                  style="PanelMuted.TLabel").pack(anchor="w", pady=(0, 12))
        self.chips = []
        chip = tk.Frame(enc, bg=C["field"], highlightthickness=0, bd=0)
        chip.pack(fill="x")
        head = tk.Frame(chip, bg=C["field"])
        head.pack(fill="x", padx=14, pady=(12, 0))
        n = tk.Label(head, text="AES", bg=C["field"], fg=C["muted"], font=F["cap"])
        n.pack(side="left")
        tk.Label(head, text="AES-256-GCM", bg=C["field"], fg=C["secondary"],
                 font=F["cap"]).pack(side="left", padx=(8, 0))
        v = tk.Label(chip, text="waiting for a session", bg=C["field"], fg=C["muted"],
                     font=F["mono_small"], anchor="w")
        v.pack(fill="x", padx=14, pady=(5, 12))
        self.chips.append((chip, n, v))

    def _build_voice(self, parent, k):
        rec = _group(parent, "Record & send")
        vr = ttk.Frame(rec, style="Panel.TFrame")
        vr.pack(fill="x")
        self.rec_btn = RecordButton(vr, self.toggle_record, bg=C["panel"])
        self.rec_btn.configure(state="disabled")
        self.rec_btn.pack(side="left")
        col = ttk.Frame(vr, style="Panel.TFrame")
        col.pack(side="left", padx=(18, 0))
        self.timer = ttk.Label(col, text="00:00", style="Timer.TLabel")
        self.timer.pack(anchor="w")
        ttk.Label(col, text="TAP THE DOT TO RECORD", style="Cap.TLabel").pack(anchor="w")
        self.meter = Waveform(vr, self.accent, bg=C["panel"])
        self.meter.pack(side="left", padx=(22, 0))
        self.file_btn = ttk.Button(vr, text="Send WAV file…", command=self.send_file, state="disabled")
        self.file_btn.pack(side="right")

        # Live call. Both sides hear the encrypted packets (noise) until either one presses
        # Decrypt; then both hear each other. Decrypt is enabled once the other side's audio arrives.
        cr = ttk.Frame(rec, style="Panel.TFrame")
        cr.pack(fill="x", pady=(14, 0))
        self.call_btn = ttk.Button(cr, text="📞  Call", width=12, command=self.toggle_call, state="disabled")
        self.call_btn.pack(side="left")
        self.decrypt_btn = ttk.Button(cr, text="🔓  Decrypt", width=17, command=self.toggle_decrypt,
                                      style=f"{k}.Accent.TButton", state="disabled")
        self.decrypt_btn.pack(side="left", padx=(10, 0))
        self.call_state = ttk.Label(cr, text="", style="PanelMuted.TLabel")
        self.call_state.pack(side="left", padx=(16, 0))
        self._set_call_state("Live call: both laptops press Call", C["muted"])

        ib = _group(parent, "Received", fill="both", expand=True)
        ir = ttk.Frame(ib, style="Panel.TFrame")
        ir.pack(fill="both", expand=True)
        wrap, self.inbox = _listbox(ir, 4)
        wrap.pack(side="left", fill="both", expand=True)
        self.inbox.bind("<Double-Button-1>", lambda e: self.play_selected())
        btns = ttk.Frame(ir, style="Panel.TFrame")
        btns.pack(side="left", padx=(12, 0), anchor="n")
        ttk.Button(btns, text="▶  Play", command=self.play_selected).pack(fill="x")
        ttk.Button(btns, text="■  Stop", command=audio.stop_playback).pack(fill="x", pady=(8, 0))

    def _role_changed(self):
        role = self.role.get()
        other = "connect" if role == "listen" else "listen"
        if self.port.get() == self.PORTS[other]:
            self.port.set(self.PORTS[role])
        if role == "listen":
            self.host_entry.configure(state="disabled")
            self.host_hint.configure(text="Not used when listening")
        else:
            self.host_entry.configure(state="normal")
            self.host_hint.configure(text="IP of the relay, or of the other peer")

    def _set_chips(self, lk):
        if lk is None:
            values = ["Waiting for a session"]
        else:
            values = [f"256-bit key · id {hashlib.sha256(lk.aes).hexdigest()[:8].upper()}"]
        for (chip, n, v), text in zip(self.chips, values):
            on = lk is not None
            n.configure(fg=self.accent if on else C["muted"])
            v.configure(text=text, fg=C["fg"] if on else C["muted"])

    def logmsg(self, text):
        self.post(self._append, self.log, text)

    def start(self):
        try:
            port = int(self.port.get())
        except ValueError:
            messagebox.showerror("Port", "Port must be a number")
            return
        passphrase = self.passphrase.get()
        if not passphrase:
            messagebox.showerror("Passphrase", "Enter the shared passphrase first "
                                 "(the same one on both laptops).")
            return
        self.logmsg("The passphrase stays on this laptop - only an HMAC proof of it is exchanged")
        warning = passphrase_warning(passphrase)
        if warning:
            self.logmsg("WARNING: " + warning)
        self.peer = Peer(passphrase, self.name.get() or "peer",
                         on_voice=lambda m: self.post(self._on_voice, m),
                         on_text=lambda s, t: self.logmsg(f"{s}: {t}"),
                         on_log=self.logmsg,
                         on_closed=lambda e: self.post(self._on_closed, e),
                         on_stream=self._on_call_audio,
                         on_decrypt=lambda on: self.post(self._show_decrypt, on))
        self.start_btn.configure(state="disabled")
        role, host = self.role.get(), self.host.get().strip()
        self.pill.set("Waiting for peer…" if role == "listen" else "Connecting…", WARN)

        def run():
            try:
                if role == "listen":
                    self.peer.listen_and_accept(port)
                else:
                    self.peer.connect(host, port)
                self.post(self._on_connected)
            except Exception as e:
                self.logmsg(f"Handshake failed: {e}")
                self.post(self._on_closed, e)
        threading.Thread(target=run, daemon=True).start()

    def _on_connected(self):
        self.pill.set(f"Secure · {self.peer.channel.peer_name}", GOOD)
        self._set_chips(self.peer.channel.layer_keys)
        self.rec_btn.configure(state="normal")
        self.call_btn.configure(state="normal")
        self.file_btn.configure(state="normal")
        self.shell.show("voice")

    def _on_closed(self, err):
        self.pill.set("Connection failed" if err else "Disconnected", BAD if err else MUTED)
        self._set_chips(None)
        if self.in_call:
            self._end_call()
        if self.rec_start is not None:
            self.recorder.stop()
            self.rec_start = None
            self.rec_btn.configure(text="●  Record", style=f"{self.k}.Accent.TButton")
        self.rec_btn.configure(state="disabled")
        self.call_btn.configure(state="disabled")
        self.file_btn.configure(state="disabled")
        self.start_btn.configure(state="normal")

    def toggle_call(self):
        if not self.in_call:
            if self.rec_start is not None:
                messagebox.showerror("Call", "Finish the current recording first.")
                return
            self._heard_peer = False
            try:
                self.player.start()
                self.peer.start_call(decrypt=False)      # every call starts on noise
                self.recorder.start(on_block=self.peer.send_stream_block)
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                self._end_call()
                return
            self.in_call = True
            self.call_btn.configure(text="■  End call", style=f"{self.k}.Danger.TButton")
            self.rec_btn.configure(state="disabled")
            self.file_btn.configure(state="disabled")
            name = self.peer.channel.peer_name
            self.pill.set(f"On call · waiting for {name}", WARN)
            self._set_call_state("Waiting for the other laptop to press Call…", WARN)
            self._call_tick()
        else:
            self._end_call()

    def _set_call_state(self, text, colour):
        self.call_state.configure(text=text, foreground=colour)

    def _on_call_audio(self, block):
        """Network thread: one call packet's worth of sound (noise or voice) to play."""
        self.player.feed(block)
        if self.in_call and not self._heard_peer:
            self._heard_peer = True
            self.post(self._peer_in_call)

    def _peer_in_call(self):
        # the other side's audio is arriving, so a Decrypt switch can reach it now
        if self.in_call and self.peer:
            self.decrypt_btn.configure(state="normal")
            self._show_decrypt(self.peer.call_decrypt)

    def toggle_decrypt(self):
        if self.in_call and self.peer:
            on = not self.peer.call_decrypt
            self.peer.set_call_decrypt(on)        # also switches the other laptop
            self._show_decrypt(on)

    def _show_decrypt(self, on):
        """Show what this laptop hears: the other side decrypted, or the raw ciphertext (noise)."""
        if not (self.in_call and self.peer and self.peer.channel):
            return
        name = self.peer.channel.peer_name
        if on:
            self.decrypt_btn.configure(text="🔒  Stop decrypting", style="TButton")
            self.pill.set(f"On call · decrypted · {name}", GOOD)
            self._set_call_state("Decrypted: you hear each other", GOOD)
        else:
            self.decrypt_btn.configure(text="🔓  Decrypt", style=f"{self.k}.Accent.TButton")
            self.pill.set(f"On call · encrypted · {name}", WARN)
            self._set_call_state("You hear noise: the call is still encrypted", WARN)

    def _end_call(self):
        self.in_call = False
        self._heard_peer = False
        try:
            self.recorder.stop()
        except Exception:
            pass
        if self.peer:
            self.peer.stop_call()
        self.player.stop()
        self.meter.set(0)
        self.call_btn.configure(text="📞  Call", style="TButton")
        self.decrypt_btn.configure(text="🔓  Decrypt", style=f"{self.k}.Accent.TButton", state="disabled")
        self._set_call_state("Live call: both laptops press Call", C["muted"])
        if self.peer and self.peer.channel:
            self.rec_btn.configure(state="normal")
            self.file_btn.configure(state="normal")
            self.pill.set(f"Secure · {self.peer.channel.peer_name}", GOOD)

    def _call_tick(self):
        if self.in_call:
            self.meter.set(self.recorder.level)
            self.root.after(80, self._call_tick)

    def toggle_record(self):
        if self.rec_start is None:
            try:
                self.recorder.start()
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                return
            self.rec_start = time.time()
            self.rec_btn.configure(text="■  Stop & Send", style=f"{self.k}.Danger.TButton")
            self.timer.configure(foreground=BAD)
            self._tick()
        else:
            pcm = self.recorder.stop()
            self.rec_start = None
            self.rec_btn.configure(text="●  Record", style=f"{self.k}.Accent.TButton")
            self.timer.configure(foreground=C["fg"])
            self.meter.set(0)
            self._send(pcm, audio.SAMPLE_RATE, audio.CHANNELS, audio.SAMPLE_WIDTH)

    def _tick(self):
        if self.rec_start is not None:
            s = int(time.time() - self.rec_start)
            self.timer.configure(text=f"{s // 60:02d}:{s % 60:02d}")
            self.meter.set(self.recorder.level)
            self.root.after(80, self._tick)

    def send_file(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if path:
            pcm, rate, ch, width = audio.load_wav(path)
            self._send(pcm, rate, ch, width)

    def _send(self, pcm, rate, ch, width):
        secs = len(pcm) / (rate * ch * width)
        if not pcm:
            self.logmsg("Nothing was recorded - check the microphone permission for Terminal/Python")
            return
        self.logmsg(f"Recorded {secs:.1f}s - encrypting and sending…")

        def run():
            try:
                self.peer.send_voice(pcm, rate, ch, width)
            except Exception as e:
                self.logmsg(f"Send failed: {e}")
        threading.Thread(target=run, daemon=True).start()

    def _on_voice(self, m: VoiceMessage):
        path = os.path.join("received", time.strftime(f"msg{m.msg_id}_%H%M%S.wav"))
        audio.save_wav(path, m.pcm, m.sample_rate, m.channels, m.sample_width)
        self.received.append(m)
        self.inbox.insert("end", f"  #{m.msg_id:<3} {time.strftime('%H:%M:%S')}   {m.duration:5.1f} s   "
                                 f"from {m.sender}   verified")
        self.inbox.see("end")

    def play_selected(self):
        sel = self.inbox.curselection()
        if sel:
            m = self.received[sel[0]]
            audio.play(m.pcm, m.sample_rate, m.channels)

    def quit(self):
        if self.peer:
            self.peer.close()
        self.root.destroy()


MODE_INFO = {
    "passive": "Passive · joins the call and forwards everything. You hear only noise — press Decrypt to brute-force the PIN, then the real voices and messages come through.",
    "active": "Active · takes over the live call. Talk to the receiver (as the sender) or to the sender (as the receiver); you can also forge voice messages.",
}


class RelayApp(_QueuedApp):
    def __init__(self, root: tk.Tk):
        super().__init__(root)
        root.title(f"{APP_NAME} — Man in the middle")
        k = self.k = _accent_styles(root, "relay")
        self.accent = ACCENTS["relay"]
        self.relay = None
        self._entropy_cache = (0, 0.0)
        self.recorder = audio.Recorder()
        self.udp_player = audio.StreamPlayer()
        self.listening = False
        self.takeover = False
        self.takeover_dir = None
        self.rec_start = None
        self.fake_pcm_recorded = None
        self.fake_rate_recorded = audio.SAMPLE_RATE
        self._alerted = -1
        self._last_frame_count = -1
        self._recovering = False
        self._shown_sig = None
        self._showing_messages = False
        self.shell = Console(self, root, f"man in the middle · {local_ip()}", maxw=900)
        self.pill = self.shell.status
        self.pill.set("idle", MUTED)
        self.log = self.shell.log

        self.shell.add_tab("setup", "Relay")
        self.shell.add_tab("intercept", "Intercept")
        self.shell.add_tab("wifi", "WiFi")
        self.shell.add_tab("net", "Network")
        self._build_setup(self.shell.add_view("setup", "Relay setup"), k)
        self._build_intercept(self.shell.add_view("intercept", "Intercepted traffic"), k)
        self._build_wifi(self.shell.add_view("wifi", "WiFi handshake crack"), k)
        self._build_net(self.shell.add_view("net", "Network devices"), k)
        self.shell.show("setup")
        self._mode_changed()
        root.update_idletasks()        # size the window to fit its tallest tab, capped to the screen
        h = max(min(root.winfo_reqheight(), root.winfo_screenheight() - 130), 580)
        root.geometry(f"1000x{h}+{max((root.winfo_screenwidth() - 1000) // 2, 0)}+40")
        self._refresh()

    def _build_setup(self, parent, k):
        cfg = _group(parent, "Relay")
        row = ttk.Frame(cfg, style="Panel.TFrame")
        row.pack(fill="x")
        self.lport = tk.StringVar(value=str(DEFAULT_PORT))
        self.dhost = tk.StringVar(value="127.0.0.1")
        self.dport = tk.StringVar(value=str(DEFAULT_PORT + 1))
        self.mode = tk.StringVar(value="passive")
        for label, var, w in (("LISTEN PORT", self.lport, 8), ("DESTINATION IP", self.dhost, 18),
                              ("DESTINATION PORT", self.dport, 8)):
            cell = _field(row, label)
            cell.pack(side="left", padx=(0, 22))
            ttk.Entry(cell, textvariable=var, style=f"{k}.TEntry", width=w).pack(anchor="w")

        mc = ttk.Frame(cfg, style="Panel.TFrame")
        mc.pack(fill="x", pady=(14, 0))
        ttk.Label(mc, text="MODE", style="Cap.TLabel").pack(anchor="w", pady=(0, 6))
        seg = ttk.Frame(mc, style="Panel.TFrame")
        seg.pack(anchor="w")
        self.mode_btns = []
        for m in MODES:
            rb = ttk.Radiobutton(seg, text=m.capitalize(), value=m, variable=self.mode, style=f"{k}.Seg.Toolbutton",
                                 command=self._mode_changed)
            rb.pack(side="left", padx=(0, 8))
            self.mode_btns.append(rb)
        self.mode_info = ttk.Label(cfg, text="", style="PanelMuted.TLabel", wraplength=600)
        self.mode_info.pack(anchor="w", pady=(10, 0))

        fk = _group(parent, "Forgery source")
        fake = ttk.Frame(fk, style="Panel.TFrame")
        fake.pack(fill="x")
        self.fake_path = tk.StringVar()
        self.fake_entry = ttk.Entry(fake, textvariable=self.fake_path, style=f"{k}.TEntry")
        self.fake_entry.pack(side="left", fill="x", expand=True)
        self.fake_rec_btn = ttk.Button(fake, text="●  Record", width=12, command=self.toggle_fake_record)
        self.fake_rec_btn.pack(side="left", padx=(10, 0))
        self.fake_timer = ttk.Label(fake, text="", style="PanelMuted.TLabel")
        self.fake_timer.pack(side="left", padx=(10, 0))
        self.fake_btn = ttk.Button(fake, text="Browse…", command=self._browse_fake)
        self.fake_btn.pack(side="left", padx=(10, 0))
        self.voice_btn = ttk.Button(fake, text="Forge in sender's voice", command=self.forge_senders_voice)
        self.voice_btn.pack(side="left", padx=(10, 0))

        vi = _group(parent, "Voice input")
        vir = ttk.Frame(vi, style="Panel.TFrame")
        vir.pack(fill="x")
        self.input_device = None
        self._mic_map = {}
        cell = _field(vir, "MICROPHONE / CABLE")
        cell.pack(side="left", fill="x", expand=True)
        self.mic_combo = ttk.Combobox(cell, state="readonly", style="TCombobox")
        self.mic_combo.pack(anchor="w", fill="x")
        self.mic_combo.bind("<<ComboboxSelected>>", self._mic_changed)
        ttk.Button(vir, text="↻ Refresh", command=self._refresh_mics).pack(side="left", padx=(10, 0), anchor="s")
        ttk.Label(vi, text="to talk in the sender's cloned voice: run seed-VC (mic → the sender's model) "
                           "into a virtual cable like BlackHole, then pick that cable here. Leave on "
                           "“System default” to talk in your own voice.",
                  style="PanelMuted.TLabel", wraplength=600).pack(anchor="w", pady=(10, 0))
        self._refresh_mics()

        foot = ttk.Frame(parent, style="TFrame")
        foot.pack(fill="x", pady=(2, 0))
        self.btn = ttk.Button(foot, text="Start relay", style=f"{k}.Accent.TButton", command=self.start)
        self.btn.pack(side="right")
        self.stop_btn = ttk.Button(foot, text="Stop relay", command=self.stop_relay, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 10))
        ttk.Label(foot, text="Passive and active switch live — no need to stop the relay", style="Dim.TLabel").pack(side="left")

    def _build_intercept(self, parent, k):
        sig = _group(parent, "Signal")
        row = ttk.Frame(sig, style="Panel.TFrame")
        row.pack(fill="x")
        self.tiles = {}
        for i, (key, title) in enumerate((("frames", "Frames seen"), ("bytes", "Intercepted"),
                                          ("entropy", "Entropy"))):
            cell = ttk.Frame(row, style="Panel.TFrame")
            cell.grid(row=0, column=i, sticky="w", padx=(0 if i == 0 else 44, 0))
            ttk.Label(cell, text=title.upper(), style="Cap.TLabel").pack(anchor="w")
            val = tk.Label(cell, text="—", bg=C["panel"], fg=C["fg"], font=F["value"])
            val.pack(anchor="w")
            note = tk.Label(cell, text="", bg=C["panel"], fg=C["muted"], font=F["cap"])
            note.pack(anchor="w")
            self.tiles[key] = (val, note)
        self.tiles["entropy"][1].configure(text="8.000 = random")

        self._build_brute(parent)

        heard = _group(parent, "Intercepted voice", fill="both", expand=True)
        hr = ttk.Frame(heard, style="Panel.TFrame")
        hr.pack(fill="both", expand=True)
        wrap, self.heard = _listbox(hr, 6)
        wrap.pack(side="left", fill="both", expand=True)
        self.heard.bind("<Double-Button-1>", lambda e: self.play_intercepted())
        hb = ttk.Frame(hr, style="Panel.TFrame")
        hb.pack(side="left", padx=(12, 0), anchor="n")
        self.play_btn = ttk.Button(hb, text="▶  Play", command=self.play_intercepted)
        self.play_btn.pack(fill="x")
        self.decrypt_btn = ttk.Button(hb, text="▶  Decrypted", command=self.play_recovered)
        self.listen_btn = ttk.Button(hb, text="🎧  Listen call", command=self.toggle_listen)
        self.talk_recv_btn = ttk.Button(hb, text="🎤  Talk to receiver", command=lambda: self.talk_to("receiver"))
        self.talk_send_btn = ttk.Button(hb, text="🎤  Talk to sender", command=lambda: self.talk_to("sender"))
        self.pb_stop_btn = ttk.Button(hb, text="■  Stop", command=audio.stop_playback)
        self._intercept_btns = [self.decrypt_btn, self.listen_btn,
                                self.talk_recv_btn, self.talk_send_btn, self.pb_stop_btn]

    def _build_wifi(self, parent, k):
        self.wifi_hs = None
        self.wifi_hs_all = []
        self.wifi_wl = None
        self.wifi_total = 0
        self.wifi_cracker = None
        self._wifi_active = False
        self._wifi_cand = ""
        data = os.path.join(os.path.dirname(__file__), "data")
        self._wifi_shs = os.path.join(data, "sample_handshake.22000")
        self._wifi_swl = os.path.join(data, "wordlist.txt")

        cap = _group(parent, "Captured handshake", pady=(0, 8))
        row = ttk.Frame(cap, style="Panel.TFrame")
        row.pack(fill="x")
        self.wifi_hs_path = tk.StringVar()
        ttk.Entry(row, textvariable=self.wifi_hs_path, style=f"{k}.TEntry").pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Open capture…", command=self._wifi_browse_capture).pack(side="left", padx=(10, 0))
        ttk.Button(row, text="Open .22000…", command=self._wifi_browse_hs).pack(side="left", padx=(10, 0))
        ttk.Button(row, text="Use sample", command=lambda: self._wifi_load_hs(self._wifi_shs)).pack(side="left", padx=(10, 0))
        self.wifi_hs_info = ttk.Label(cap, text="open a .pcap/.pcapng capture, or a hashcat 22000 file — from a network you own or are authorised to test",
                                      style="PanelMuted.TLabel", wraplength=900)
        self.wifi_hs_info.pack(anchor="w", pady=(6, 0))

        wl = _group(parent, "Wordlist", pady=(0, 8))
        wr = ttk.Frame(wl, style="Panel.TFrame")
        wr.pack(fill="x")
        self.wifi_wl_path = tk.StringVar()
        ttk.Entry(wr, textvariable=self.wifi_wl_path, style=f"{k}.TEntry").pack(side="left", fill="x", expand=True)
        ttk.Button(wr, text="Open list…", command=self._wifi_browse_wl).pack(side="left", padx=(10, 0))
        ttk.Button(wr, text="Use sample", command=lambda: self._wifi_load_wl(self._wifi_swl)).pack(side="left", padx=(10, 0))
        self.wifi_wl_info = ttk.Label(wl, text="one candidate password per line", style="PanelMuted.TLabel")
        self.wifi_wl_info.pack(anchor="w", pady=(6, 0))

        tg = _group(parent, "Select a network — build handshake from SSID", pady=(0, 8))
        tgr = ttk.Frame(tg, style="Panel.TFrame")
        tgr.pack(fill="x")
        self.wifi_ssid_var = tk.StringVar()
        ttk.Entry(tgr, textvariable=self.wifi_ssid_var, style=f"{k}.TEntry").pack(side="left", fill="x", expand=True)
        self.wifi_pw_var = tk.StringVar()
        ttk.Entry(tgr, textvariable=self.wifi_pw_var, width=14, style=f"{k}.TEntry").pack(side="left", padx=(10, 0))
        ttk.Button(tgr, text="Build target", command=self._wifi_build_target).pack(side="left", padx=(10, 0))
        self.wifi_ssid_info = ttk.Label(
            tg, text="SSID (network name), then an optional code to rehearse against — e.g. an 8-digit "
                     "date like 01011990. Leave the code empty to use the wordlist's last line. Lab only: "
                     "with no capture it synthesises the same handshake so you can test the attack offline.",
            style="PanelMuted.TLabel", wraplength=900)
        self.wifi_ssid_info.pack(anchor="w", pady=(6, 0))

        foot = ttk.Frame(parent, style="TFrame")
        foot.pack(side="bottom", fill="x", pady=(8, 0))
        self.wifi_btn = ttk.Button(foot, text="Crack password", style=f"{k}.Accent.TButton", command=self._wifi_crack)
        self.wifi_btn.pack(side="right")
        self.wifi_8_btn = ttk.Button(foot, text="Brute-force 8 digits", command=self._wifi_crack_8digit)
        self.wifi_8_btn.pack(side="right", padx=(0, 10))
        self.wifi_stop_btn = ttk.Button(foot, text="Stop", command=self._wifi_stop, state="disabled")
        self.wifi_stop_btn.pack(side="right", padx=(0, 10))
        ttk.Label(foot, text="offline attack · WPA2-PSK (PBKDF2-SHA1, 4096 rounds) · 8 digits = 10⁸ codes",
                  style="Dim.TLabel").pack(side="left")
        self.wifi_export_btn = ttk.Button(foot, text="Export .hc22000", command=self._wifi_export)
        self.wifi_export_btn.pack(side="left", padx=(12, 0))

        sw = tk.Frame(parent, bg=C["bg"])
        sw.pack(fill="x", pady=(0, 6))
        bp = tk.Frame(sw, bg=C["panel"], highlightthickness=1, highlightbackground=C["line"], highlightcolor=C["line"])
        bp.pack(fill="x")
        self.wifi_panel = bp
        inner = ttk.Frame(bp, style="Panel.TFrame", padding=(20, 12))
        inner.pack(fill="both", expand=True)
        hdr = ttk.Frame(inner, style="Panel.TFrame")
        hdr.pack(fill="x", pady=(0, 6))
        ttk.Label(hdr, text="▸", style="SecChevron.TLabel").pack(side="left", padx=(0, 7))
        ttk.Label(hdr, text="WPA2 BRUTE FORCE", style="SecHead.TLabel").pack(side="left")
        self.wifi_state = tk.Label(hdr, text="idle", bg=C["panel"], fg=C["muted"], font=F["mono_small"])
        self.wifi_state.pack(side="right")
        self.wifi_cand = tk.Label(inner, text="········", bg=C["panel"], fg=C["muted"], font=F["timer"])
        self.wifi_cand.pack(anchor="w")
        self.wifi_sub = tk.Label(inner, text="each guess: PBKDF2(4096) → PTK → MIC, matched against the captured handshake",
                                 bg=C["panel"], fg=C["muted"], font=F["cap"])
        self.wifi_sub.pack(anchor="w", pady=(2, 6))
        self.wifi_meter = SegMeter(inner, bg=C["panel"], n=34)
        self.wifi_meter.pack(fill="x")
        self.wifi_stat = tk.Label(inner, text="", bg=C["panel"], fg=C["secondary"], font=F["mono_small"])
        self.wifi_stat.pack(anchor="w", pady=(6, 0))

        common = os.path.join(data, "common-passwords.txt")    # default wordlist, ready to crack
        if os.path.exists(common):
            self._wifi_load_wl(common)

    def _wifi_browse_hs(self):
        p = filedialog.askopenfilename(filetypes=[("hashcat 22000", "*.22000 *.hc22000 *.txt"), ("all files", "*")])
        if p:
            self._wifi_load_hs(p)

    def _wifi_browse_capture(self):
        p = filedialog.askopenfilename(filetypes=[("packet capture", "*.pcap *.pcapng *.cap"), ("all files", "*")])
        if p:
            self._wifi_load_capture(p)

    def _wifi_browse_wl(self):
        p = filedialog.askopenfilename(filetypes=[("wordlist", "*.txt *.lst"), ("all files", "*")])
        if p:
            self._wifi_load_wl(p)

    def _wifi_show_hs(self, handshakes, path_text):
        """Install the extracted handshake(s) as the crack target and describe them."""
        self.wifi_hs_all = handshakes
        hs = self.wifi_hs = handshakes[0]
        self.wifi_hs_path.set(path_text)
        kind = "PMKID" if hs.kind == "pmkid" else "4-way handshake"
        extra = "" if len(handshakes) == 1 else f" · {len(handshakes)} frame pairings"
        self.wifi_hs_info.configure(
            text=f"{kind} · SSID “{hs.ssid}” · AP {hs.fmt_mac(hs.mac_ap)} · client {hs.fmt_mac(hs.mac_client)}{extra}")
        return kind

    def _wifi_load_hs(self, path):
        try:
            handshakes = wifi.load_22000(path)
        except Exception as e:
            messagebox.showerror("Handshake", str(e))
            return
        kind = self._wifi_show_hs(handshakes, path)
        self.post(self._append, self.log, f"[wifi] loaded {kind} for '{handshakes[0].ssid}'")

    def _wifi_load_capture(self, path):
        """Extract a handshake straight from a .pcap/.pcapng (the in-app hcxtools step)."""
        try:
            handshakes = pcap.extract_handshakes(path)
        except ValueError as e:
            if "no SSID" not in str(e):
                messagebox.showerror("Capture", str(e))
                return
            essid = simpledialog.askstring(
                "Network name",
                "This capture has a handshake but no beacon naming the network.\n"
                "Enter the SSID (network name) to crack:",
                parent=self.root)
            if not essid:
                return
            try:
                handshakes = pcap.extract_handshakes(path, essid=essid.strip())
            except Exception as e2:
                messagebox.showerror("Capture", str(e2))
                return
        except Exception as e:
            messagebox.showerror("Capture", str(e))
            return
        kind = self._wifi_show_hs(handshakes, path)
        self.post(self._append, self.log,
                  f"[wifi] extracted {kind} for '{handshakes[0].ssid}' "
                  f"({len(handshakes)} pairing{'' if len(handshakes)==1 else 's'}) from {os.path.basename(path)}")

    def _wifi_load_wl(self, path):
        try:
            total = wifi.count_lines(path)
        except Exception as e:
            messagebox.showerror("Wordlist", str(e))
            return
        self.wifi_wl = path
        self.wifi_total = total
        self.wifi_wl_path.set(path)
        self.wifi_wl_info.configure(text=f"{total:,} candidate password" + ("" if total == 1 else "s"))

    def _wifi_build_target(self):
        """Build the crack target from a typed SSID + the password in the wordlist.

        macOS won't hand an app a live monitor-mode capture, so for the lab demo we
        synthesise the same 4-way handshake from the network name and the real password
        (kept only in the wordlist, as its last line). The attack below is then genuine.
        """
        ssid = (self.wifi_ssid_var.get() or "").strip()
        if not ssid:
            messagebox.showinfo("Target", "Type the network name (SSID) first.")
            return
        password = (self.wifi_pw_var.get() or "").strip()   # optional lab-demo code
        if not password:
            if not self.wifi_wl:
                messagebox.showinfo("Target", "Type a code to rehearse against, or load the wordlist "
                                              "(its last line is used as the network's password).")
                return
            words = list(wifi.iter_wordlist(self.wifi_wl))
            if not words:
                messagebox.showinfo("Target", "The wordlist is empty — add the network's password as the last line.")
                return
            password = words[-1]
        try:
            hs = wifi.make_handshake(password, ssid)
        except ValueError as e:
            messagebox.showerror("Target", str(e))
            return
        self._wifi_show_hs([hs], f"built from SSID “{ssid}”")
        hint = "press Brute-force 8 digits" if password.isdigit() and len(password) == 8 else "press Crack password"
        self.post(self._append, self.log,
                  f"[wifi] target built for '{ssid}' — 4-way handshake ready; {hint}")

    def _wifi_export(self):
        """Write the selected network's handshake as a hashcat 22000 file, so the real
        GPU crack can run in hashcat (e.g. an 8-digit mask on a discrete GPU)."""
        if not self.wifi_hs:
            messagebox.showinfo("Export", "Select a network first — Open capture… or Build target.")
            return
        name = (self.wifi_hs.ssid or "target").replace(os.sep, "_") or "target"
        path = filedialog.asksaveasfilename(
            defaultextension=".hc22000", initialfile=f"{name}.hc22000",
            filetypes=[("hashcat 22000", "*.hc22000 *.22000"), ("all files", "*")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                for hs in (self.wifi_hs_all or [self.wifi_hs]):
                    f.write(wifi.to_22000(hs) + "\n")
        except OSError as e:
            messagebox.showerror("Export", str(e))
            return
        base = os.path.basename(path)
        self.post(self._append, self.log, f"[wifi] exported handshake → {path}")
        messagebox.showinfo(
            "Exported for hashcat",
            f"Saved {base}.\n\nCrack every 8-digit code on your GPU with:\n\n"
            f"hashcat -m 22000 -a 3 \"{base}\" ?d?d?d?d?d?d?d?d")

    def _wifi_crack(self):
        if self._wifi_active:
            return
        if not self.wifi_hs:
            messagebox.showinfo("Crack", "Select a network first — Open capture… to load a handshake, "
                                         "or type an SSID and press Build target.")
            return
        if not self.wifi_wl:
            messagebox.showinfo("Crack", "Load a wordlist first (or press Use sample).")
            return
        self._wifi_start(wifi.iter_wordlist(self.wifi_wl), self.wifi_total,
                         "the wordlist, matched against the handshake")

    def _wifi_crack_8digit(self):
        """Brute-force the whole 8-digit numeric keyspace (10^8) against the selected
        network — dates and simple patterns first, then the full 00000000–99999999 sweep."""
        if self._wifi_active:
            return
        if not self.wifi_hs:
            messagebox.showinfo("Brute-force 8 digits",
                                "Select a network first — Open capture… to load a real handshake, "
                                "or type an SSID and press Build target.")
            return
        self.post(self._append, self.log,
                  "[wifi] 8-digit brute force: sweeping 100,000,000 codes — dates & patterns first "
                  "(a date falls in seconds; a random code can take hours on CPU).")
        self._wifi_start(wifi.iter_8digit(), wifi.EIGHT_DIGIT_TOTAL,
                         "every 8-digit code (00000000–99999999), dates first")

    def _wifi_start(self, words, total, label):
        """Shared launcher for both the wordlist attack and the 8-digit sweep."""
        self.wifi_total = total
        self._wifi_cand = ""
        self.wifi_sub.configure(text=f"brute-forcing {label} · each guess: PBKDF2(4096) → PTK → MIC",
                                fg=C["muted"])
        self.wifi_cracker = wifi.WifiCracker(
            self.wifi_hs_all or self.wifi_hs, words, total,
            on_progress=lambda tries, cand: setattr(self, "_wifi_cand", cand),
            on_log=lambda t: self.post(self._append, self.log, t))
        self._wifi_active = True
        self.wifi_btn.configure(state="disabled")
        self.wifi_8_btn.configure(state="disabled")
        self.wifi_stop_btn.configure(state="normal")
        self.wifi_panel.configure(highlightbackground=WARN, highlightcolor=WARN)
        self.wifi_state.configure(text="running", fg=WARN)
        self.pill.set("Cracking WiFi…", WARN)
        self.wifi_cracker.start()
        self._wifi_tick()

    def _wifi_stop(self):
        if self.wifi_cracker:
            self.wifi_cracker.stop()

    def _wifi_tick(self):
        c = self.wifi_cracker
        if not c:
            return
        total = max(self.wifi_total, 1)
        tries = c.tries
        frac = min(1.0, tries / total)
        if not c.done:
            self.wifi_meter.set(frac, WARN)
            self.wifi_cand.configure(text=(self._wifi_cand or "…")[:24], fg=WARN)
            self.wifi_stat.configure(text=f"{tries:,} / {total:,} passwords tried")
            self.root.after(60, self._wifi_tick)
            return
        self._wifi_active = False
        self.wifi_btn.configure(state="normal")
        self.wifi_8_btn.configure(state="normal")
        self.wifi_stop_btn.configure(state="disabled")
        if c.found:
            self.wifi_meter.set(1.0, GOOD)
            self.wifi_panel.configure(highlightbackground=GOOD, highlightcolor=GOOD)
            self.wifi_cand.configure(text=c.found[:24], fg=GOOD)
            self.wifi_sub.configure(text=f"network  “{c.hs.ssid}”  ·  WPA2-PSK handshake", fg=GOOD)
            self.wifi_state.configure(text="cracked", fg=GOOD)
            self.wifi_stat.configure(text=f"SSID “{c.hs.ssid}” · password “{c.found}” · {c.tries:,} tries · {c.secs:.1f}s")
            self.pill.set(f"WiFi cracked · {c.hs.ssid} · {c.found}", GOOD)
        else:
            colour = MUTED if c._stop.is_set() else BAD
            self.wifi_meter.set(frac, colour)
            self.wifi_panel.configure(highlightbackground=colour, highlightcolor=colour)
            self.wifi_cand.configure(text="—" * 8, fg=colour)
            self.wifi_state.configure(text="stopped" if c._stop.is_set() else "no match", fg=colour)
            msg = "stopped" if c._stop.is_set() else "not in the wordlist — a strong passphrase holds"
            self.wifi_stat.configure(text=f"{msg} ({c.tries:,} tries · {c.secs:.1f}s)")
            self.pill.set("WiFi: no match" if not c._stop.is_set() else "WiFi: stopped", MUTED)

    # ----------------------------------------------------------------- network
    def _build_net(self, parent, k):
        self.net_scanner = None
        self._net_active = False
        self._net_prog = (0, 0)

        info = _group(parent, "Network devices")
        ttk.Label(info, text="After you join the cracked network, scan the local subnet to list every "
                             "device — IP, MAC and a best-effort name. Scan only a network you own or "
                             "are authorised to test.",
                  style="PanelMuted.TLabel", wraplength=640).pack(anchor="w")

        st = ttk.Style()
        st.configure("Net.Treeview", background=C["panel"], fieldbackground=C["panel"],
                     foreground=C["fg"], font=F["mono_small"], rowheight=26, borderwidth=0)
        st.configure("Net.Treeview.Heading", background=C["field"], foreground=C["muted"],
                     font=F["cap"], relief="flat", borderwidth=0)
        st.map("Net.Treeview", background=[("selected", C["field"])], foreground=[("selected", ACCENT)])
        st.map("Net.Treeview.Heading", background=[("active", C["field"])])

        wrap = tk.Frame(parent, bg=C["panel"], highlightthickness=1,
                        highlightbackground=C["line"], highlightcolor=C["line"])
        wrap.pack(fill="both", expand=True, pady=(0, 14))
        self.net_tree = ttk.Treeview(wrap, columns=("ip", "mac", "name"), show="headings",
                                     height=9, style="Net.Treeview")
        for col, title, w in (("ip", "IP ADDRESS", 150), ("mac", "MAC ADDRESS", 190), ("name", "NAME", 380)):
            self.net_tree.heading(col, text=title)
            self.net_tree.column(col, width=w, anchor="w", stretch=(col == "name"))
        self.net_tree.pack(fill="both", expand=True, padx=1, pady=1)

        self.net_status = tk.Label(parent, text="not scanned yet — join the hotspot, then press Scan",
                                   bg=C["bg"], fg=C["muted"], font=F["mono_small"], wraplength=760, justify="left")
        self.net_status.pack(anchor="w", pady=(0, 10))

        foot = ttk.Frame(parent, style="TFrame")
        foot.pack(fill="x", pady=(2, 0))
        self.net_btn = ttk.Button(foot, text="Scan network", style=f"{k}.Accent.TButton", command=self._net_scan)
        self.net_btn.pack(side="right")
        self.net_stop_btn = ttk.Button(foot, text="Stop", command=self._net_stop, state="disabled")
        self.net_stop_btn.pack(side="right", padx=(0, 10))
        ttk.Label(foot, text="ARP sweep of the local subnet · your own network only",
                  style="Dim.TLabel").pack(side="left")

    def _net_scan(self):
        if self._net_active:
            return
        for r in self.net_tree.get_children():
            self.net_tree.delete(r)
        ssid = self.wifi_hs.ssid if getattr(self, "wifi_hs", None) else ""
        self._net_prog = (0, 0)
        self.net_scanner = netscan.NetScanner(
            "en0", ssid=ssid,
            on_log=lambda t: self.post(self._append, self.log, t),
            on_progress=lambda done, total: setattr(self, "_net_prog", (done, total)))
        self._net_active = True
        self.net_btn.configure(state="disabled")
        self.net_stop_btn.configure(state="normal")
        self.net_status.configure(text="scanning…", fg=WARN)
        self.net_scanner.start()
        self._net_tick()

    def _net_stop(self):
        if self.net_scanner:
            self.net_scanner.stop()

    def _net_tick(self):
        s = self.net_scanner
        if not s:
            return
        if not s.done:
            done, total = self._net_prog
            self.net_status.configure(text=(f"scanning… {done}/{total} addresses" if total else "scanning…"), fg=WARN)
            self.root.after(120, self._net_tick)
            return
        self._net_active = False
        self.net_btn.configure(state="normal")
        self.net_stop_btn.configure(state="disabled")
        if s.error:
            self.net_status.configure(text=s.error, fg=BAD)
            self.pill.set("Network: not connected", MUTED)
            return
        for d in s.devices:
            mac = d.mac or ("hidden by macOS" if s.masked else "—")
            self.net_tree.insert("", "end", values=(d.ip, mac, d.name))
        subnet = (".".join(s.ip.split(".")[:3]) + ".0") if s.ip else "?"
        if s.masked:
            self.net_status.configure(
                text=(f"{len(s.devices)} device(s) found on {subnet} by probing · macOS hides MAC addresses "
                      "from this Python, so a device whose firewall drops everything can't be seen. "
                      "Windows PC missing? On the PC set this Wi-Fi to Private (Settings → Network → "
                      "Wi-Fi → network properties), then rescan"),
                fg=WARN)
        else:
            self.net_status.configure(text=f"{len(s.devices)} device(s) found on {subnet} · scan complete", fg=GOOD)
        self.pill.set(f"{len(s.devices)} devices on the network", GOOD)

    def _build_brute(self, parent):
        """A hidden 'brute force' scene that appears when Decrypted is pressed and
        animates the PIN search (real tries + recovered PIN) before the voice plays."""
        self.brute_wrap = tk.Frame(parent, bg=C["bg"])
        self.brute_wrap.pack(fill="x", pady=(0, 16))
        bp = tk.Frame(self.brute_wrap, bg=C["panel"], highlightthickness=1,
                      highlightbackground=WARN, highlightcolor=WARN)
        self.brute_panel = bp
        inner = ttk.Frame(bp, style="Panel.TFrame", padding=(20, 16))
        inner.pack(fill="both", expand=True)
        hdr = ttk.Frame(inner, style="Panel.TFrame")
        hdr.pack(fill="x", pady=(0, 10))
        ttk.Label(hdr, text="▸", style="SecChevron.TLabel").pack(side="left", padx=(0, 7))
        ttk.Label(hdr, text="BRUTE FORCE", style="SecHead.TLabel").pack(side="left")
        self.brute_state = tk.Label(hdr, text="running", bg=C["panel"], fg=WARN, font=F["mono_small"])
        self.brute_state.pack(side="right")
        self.brute_lock = DigitLock(inner, bg=C["panel"], cells=5)
        self.brute_lock.pack(anchor="w")
        self.brute_sub = tk.Label(inner, text="spraying every PIN at the handshake until the key falls out…",
                                  bg=C["panel"], fg=C["muted"], font=F["cap"])
        self.brute_sub.pack(anchor="w", pady=(10, 12))
        self.brute_meter = SegMeter(inner, bg=C["panel"], n=28)
        self.brute_meter.pack(fill="x")
        self.brute_stat = tk.Label(inner, text="", bg=C["panel"], fg=C["secondary"], font=F["mono_small"])
        self.brute_stat.pack(anchor="w", pady=(10, 0))
        self._brute_active = False
        self._brute_ready_flag = False
        self._brute_recovered = None
        self._brute_pick = None

    def _brute_hide(self):
        if hasattr(self, "brute_panel"):
            self._brute_active = False
            self.brute_panel.pack_forget()

    def _brute_begin(self):
        self.brute_panel.pack(fill="x")
        self._brute_active = True
        self._brute_ready_flag = False
        self._brute_recovered = None
        self._brute_t0 = time.time()
        self._brute_dur = 2.4
        self.post(self._append, self.log, "[relay] brute-forcing the PIN from the captured handshake…")
        self._brute_render(0.0, 0, None)
        self._brute_tick()

    def _brute_ready(self, recovered, pick):
        self._brute_recovered = recovered
        self._brute_pick = pick
        self._brute_ready_flag = True

    def _brute_tick(self):
        if not self._brute_active:
            return
        r = self.relay
        total = max(getattr(r, "crack_total", 100000) if r else 100000, 1)
        digits = len(str(total - 1))
        if r and getattr(r, "cracking", False) and not r.cracked_pin:
            self._brute_render(min(0.985, r.crack_tries / total), r.crack_tries, None, digits)
            self.root.after(60, self._brute_tick)
            return
        pin = r.cracked_pin if r else None
        tries_final = (getattr(r, "crack_tries", 0) if r else 0) or 1
        a = min(1.0, (time.time() - self._brute_t0) / self._brute_dur)
        ease = 1 - (1 - a) ** 3
        if a < 1.0 or not self._brute_ready_flag:
            self._brute_render(max(0.04, ease), int(ease * tries_final), None, digits)
            self.root.after(45, self._brute_tick)
            return
        self._brute_active = False
        if pin:
            self._brute_render(1.0, tries_final, pin, digits)
            self._sync_decrypt_btn()
            self._brute_play()
        elif getattr(r, "_crack_failed", False):
            self._brute_end("no PIN", "not a short PIN — the passphrase held", BAD, "-" * digits, 1.0)
        else:
            self._brute_end("waiting", "no handshake captured yet — connect the peers",
                            MUTED, "·" * digits, 0.0)

    def _brute_render(self, frac, tries, pin, digits=5):
        total = max(getattr(self.relay, "crack_total", 10 ** digits) if self.relay else 10 ** digits, 1)
        self.brute_lock.set_cells(digits)
        if pin is None:
            self.brute_lock.spin(WARN)
            self.brute_meter.set(frac, WARN)
            self.brute_panel.configure(highlightbackground=WARN, highlightcolor=WARN)
            self.brute_state.configure(text="running", fg=WARN)
            self.brute_stat.configure(text=f"{tries:,} / {total:,} keys tried")
        else:
            self.brute_lock.lock(pin, GOOD)
            self.brute_meter.set(1.0, GOOD)
            self.brute_panel.configure(highlightbackground=GOOD, highlightcolor=GOOD)
            self.brute_state.configure(text="cracked", fg=GOOD)
            self.brute_stat.configure(text=f"PIN recovered after {tries:,} keys · AES-256 key exposed")

    def _brute_end(self, state, stat, colour, cand, frac):
        self.brute_meter.set(frac, colour)
        self.brute_panel.configure(highlightbackground=colour, highlightcolor=colour)
        self.brute_lock.fill_char(cand[:1] if cand else "·", colour)
        self.brute_state.configure(text=state, fg=colour)
        self.brute_stat.configure(text=stat)

    def _brute_play(self):
        recovered = self._brute_recovered
        if not recovered:
            self.post(self._append, self.log, "[relay] key recovered — nothing recorded yet; Listen call now plays the real voices")
            return
        pick = self._brute_pick
        idx = pick if (pick is not None and pick < len(recovered)) else -1
        direction, pcm, rate = recovered[idx]
        self.post(self._append, self.log,
                  f"[relay] playing the DECRYPTED real voice ({direction}, "
                  f"{len(pcm) / 2 / rate:.1f}s) — recovered with the cracked PIN {self.relay.cracked_pin}")
        threading.Thread(target=lambda: audio.play(pcm, rate), daemon=True).start()

    def _browse_fake(self):
        p = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")], initialdir="received")
        if p:
            self.fake_path.set(p)
            self.fake_pcm_recorded = None

    def _live_forge(self):
        r = self.relay
        return bool(r and self.mode.get() == "active"
                    and getattr(r, "source_transmitting", False))

    def forge_senders_voice(self):
        r = self.relay
        if not r or self.mode.get() != "active":
            return
        if not getattr(r, "source_transmitting", False):
            messagebox.showinfo("Forge", "Wait until the source is transmitting (a message is being "
                                "intercepted), then click this to inject it back in the sender's own voice.")
            return
        self.post(self._append, self.log, "[relay] forging a fake in the sender's own voice…")
        threading.Thread(target=r.inject_in_senders_voice, daemon=True).start()

    def _refresh_mics(self):
        devs = audio.list_input_devices()
        self._mic_map = {name: idx for idx, name in devs}
        names = [name for _, name in devs]
        self.mic_combo.configure(values=names)
        if self.mic_combo.get() not in names:
            self.mic_combo.set(names[0])
            self.input_device = None

    def _mic_changed(self, _evt=None):
        name = self.mic_combo.get()
        self.input_device = self._mic_map.get(name)
        self.post(self._append, self.log, f"[relay] voice input → {name}")

    def toggle_fake_record(self):
        if self.rec_start is None:
            try:
                self.recorder.start(device=self.input_device)
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                return
            self.rec_start = time.time()
            self.fake_rec_btn.configure(text="■  Stop & inject" if self._live_forge() else "■  Stop")
            self.fake_timer.configure(foreground=BAD)
            self._fake_tick()
        else:
            pcm = self.recorder.stop()
            self.rec_start = None
            self.fake_rec_btn.configure(text="●  Record")
            secs = len(pcm) / (audio.SAMPLE_RATE * audio.SAMPLE_WIDTH)
            if self._live_forge():
                r = self.relay
                self.post(self._append, self.log, f"[relay] injecting your {secs:.1f}s fake message now…")
                threading.Thread(target=lambda: r.inject_fake(pcm, audio.SAMPLE_RATE), daemon=True).start()
                self.fake_timer.configure(text=f"{secs:.1f}s injected", foreground=C["muted"])
            else:
                self.fake_pcm_recorded = pcm
                self.fake_rate_recorded = audio.SAMPLE_RATE
                self.fake_path.set(f"[recorded {secs:.1f}s from mic]")
                self.fake_timer.configure(text=f"{secs:.1f}s ready", foreground=C["muted"])

    def _fake_tick(self):
        if self.rec_start is not None:
            s = int(time.time() - self.rec_start)
            self.fake_timer.configure(text=f"{s // 60:02d}:{s % 60:02d}")
            self.root.after(100, self._fake_tick)

    def _mode_changed(self):
        mode = self.mode.get()
        self.mode_info.configure(text=MODE_INFO.get(mode, ""),
                                 foreground=C["muted"] if mode == "passive" else WARN)
        state = "normal" if mode == "active" else "disabled"
        for w in (self.fake_entry, self.fake_btn, self.fake_rec_btn, self.voice_btn):
            w.configure(state=state)
        if hasattr(self, "_intercept_btns"):
            self._brute_hide()
            if mode == "passive":
                visible = [self.decrypt_btn, self.listen_btn, self.pb_stop_btn]
            else:
                visible = [self.decrypt_btn, self.listen_btn,
                           self.talk_recv_btn, self.talk_send_btn, self.pb_stop_btn]
            for w in self._intercept_btns:
                w.pack_forget()
            for w in visible:
                if w is not self.decrypt_btn:
                    w.configure(state="normal")
                w.pack(fill="x", pady=(8, 0))
            self._sync_decrypt_btn()
        r = self.relay
        if r and not r.done.is_set():
            r.mode = mode
            if mode == "active":
                self.post(self._append, self.log,
                          "[relay] → ACTIVE · press ▶ Decrypted to recover the key, then take over the call")
            else:
                if self.takeover:
                    self._stop_takeover()
                r._call_takeover = False
                self.post(self._append, self.log,
                          "[relay] → PASSIVE · forwarding only; you hear noise until you decrypt")

    def _sync_decrypt_btn(self):
        """Decrypt is a one-shot: once the PIN is cracked it is the same key forever, so lock
        the button and show the recovered state instead of re-running the brute force."""
        if not hasattr(self, "decrypt_btn"):
            return
        r = self.relay
        want_lock = bool(r and getattr(r, "_cracked", False))
        if want_lock == bool(self.decrypt_btn.instate(["disabled"])):
            return
        if want_lock:
            self.decrypt_btn.configure(text="✓  Key recovered", state="disabled",
                                       style=f"{self.k}.Done.TButton")
        else:
            self.decrypt_btn.configure(text="▶  Decrypted", state="normal", style="TButton")

    def _refresh(self):
        r = self.relay
        if r:
            items = list(r.intercepted)
            self._sync_decrypt_btn()
            if getattr(r, "_cracked", False) and not self._recovering:
                fc = sum(m.frames for m in items) + sum(len(b) for b in getattr(r, "_udp_audio", {}).values())
                if fc != self._last_frame_count:
                    self._last_frame_count = fc
                    self._recovering = True

                    def _rec():
                        try:
                            r.recover_all()
                        finally:
                            self._recovering = False
                    threading.Thread(target=_rec, daemon=True).start()
            recovered = list(getattr(r, "recovered", []) or [])
            self._showing_messages = bool(recovered)
            if recovered:
                rows = [f"  voice {i + 1}   {d}   {len(p) / 2 / rt:.1f} s"
                        for i, (d, p, rt) in enumerate(recovered)]
            else:
                rows = ["  " + m.label() for m in items]
            sig = tuple(rows)
            if sig != self._shown_sig:
                sel = self.heard.curselection()
                self.heard.delete(0, "end")
                for row in rows:
                    self.heard.insert("end", row)
                for i in sel:
                    if i < len(rows):
                        self.heard.selection_set(i)
                self._shown_sig = sig
            frames = sum(m.frames for m in items)
            size = sum(len(m.data) for m in items)
            self.tiles["frames"][0].configure(text=f"{frames:,}")
            bursts = len(items)
            note = f"{bursts} capture burst" + ("" if bursts == 1 else "s")
            msgs = len(getattr(r, "recovered", []) or [])
            if msgs:
                note += f", {msgs} voice message" + ("" if msgs == 1 else "s")
            self.tiles["frames"][1].configure(text=note)
            self.tiles["bytes"][0].configure(text=f"{size / 1e6:.2f} MB" if size >= 1e5 else f"{size / 1e3:.1f} KB")
            self.tiles["bytes"][1].configure(text=f"≈ {size / 32000:.0f} s of audio" if size else "nothing yet")
            if items and size != self._entropy_cache[0]:
                sample = bytes(items[-1].data[-400_000:])
                self._entropy_cache = (size, shannon_entropy(sample))
            if items:
                e = self._entropy_cache[1]
                self.tiles["entropy"][0].configure(text=f"{e:.3f}", foreground=GOOD if e > 7.9 else WARN)
            transmitting = getattr(r, "source_transmitting", False)
            detections = getattr(r, "detections", 0)
            if transmitting and detections != self._alerted:
                self._alerted = detections
                self.post(self._append, self.log,
                          "[relay] ⚠ source detected and intercepted - press ●  Record to capture "
                          "your fake, then stop to inject it")
            if getattr(r, "cracking", False):
                pct = int(r.crack_tries * 100 / max(r.crack_total, 1))
                self.pill.set(f"Brute-forcing… {pct}%  ({r.crack_tries:,}/{r.crack_total:,})", WARN)
            elif transmitting:
                self.pill.set("Source sending - record & inject!", BAD)
            elif getattr(r, "injections", 0):
                n = r.injections
                self.pill.set(f"Fake injected ×{n} · PIN {r.cracked_pin}", WARN)
            elif r.cracked_pin:
                self.pill.set(f"Cracked · PIN {r.cracked_pin}", WARN)
            elif r.done.is_set():
                self.pill.set("Finished", MUTED)
            elif items:
                self.pill.set(f"Intercepting · {self.mode.get()}", WARN)
        self.root.after(700, self._refresh)

    def play_intercepted(self):
        r = self.relay
        if not r:
            return
        if self._showing_messages:
            rec = list(getattr(r, "recovered", []) or [])
            if not rec:
                return
            sel = self.heard.curselection()
            i = sel[0] if (sel and sel[0] < len(rec)) else -1
            direction, pcm, rate = rec[i]
            self.post(self._append, self.log,
                      f"[relay] playing the DECRYPTED voice ({direction}, {len(pcm) / 2 / rate:.1f}s)")
            threading.Thread(target=lambda: audio.play(pcm, rate), daemon=True).start()
            return
        if not r.intercepted:
            return
        sel = self.heard.curselection()
        m = r.intercepted[sel[0]] if sel else r.intercepted[-1]
        self.post(self._append, self.log,
                  f"[relay] playing intercepted ciphertext as audio ({m.seconds():.1f}s) - "
                  "noise only, the speech cannot be recovered without the session key")
        audio.play(m.as_pcm())

    def toggle_listen(self):
        r = self.relay
        if not r:
            messagebox.showinfo("Listen", "Start the relay first, then a live call can be intercepted.")
            return
        if not self.listening:
            try:
                self.udp_player.start()
            except Exception as e:
                messagebox.showerror("Audio", str(e))
                return
            r.on_udp_audio = lambda d, pcm: self.udp_player.feed(pcm, track=d)
            self.listening = True
            self.listen_btn.configure(text="■  Stop listening")
            if self.mode.get() == "passive" and r.aes_key is None:
                self.post(self._append, self.log, "[relay] listening to the live call — you hear only noise until you decrypt…")
            else:
                self.post(self._append, self.log, "[relay] listening to the live call (decrypted in real time)…")
        else:
            self._stop_listen()

    def _stop_listen(self):
        self.listening = False
        if self.relay:
            self.relay.on_udp_audio = lambda d, pcm: None
        self.udp_player.stop()
        self.listen_btn.configure(text="🎧  Listen call")

    def talk_to(self, direction):
        r = self.relay
        if not r or self.mode.get() != "active":
            return
        if self.takeover and self.takeover_dir == direction:
            self._stop_takeover()
            return
        if not getattr(r, "call_active", False):
            messagebox.showinfo("Take over", "Wait for a live call to start, then take it over.")
            return
        if r.aes_key is None:
            messagebox.showinfo("Take over", "Press ▶ Decrypted first to recover the key, then take over the call.")
            return
        if self.takeover:
            self._stop_takeover()
        try:
            if not self.listening:
                self.udp_player.start()
                r.on_udp_audio = lambda d, pcm: self.udp_player.feed(pcm, track=d)
                self.listening = True
                self.listen_btn.configure(text="■  Stop listening")
            self.recorder.start(on_block=r.inject_call_block, device=self.input_device)
        except Exception as e:
            messagebox.showerror("Microphone", str(e))
            return
        r.set_call_takeover(True, direction)
        self.takeover = True
        self.takeover_dir = direction
        live, other = ((self.talk_send_btn, self.talk_recv_btn) if direction == "sender"
                       else (self.talk_recv_btn, self.talk_send_btn))
        live.configure(text="■  Stop talking", style=f"{self.k}.Danger.TButton")
        other.configure(state="disabled")
        as_who = "receiver" if direction == "sender" else "sender"
        self.post(self._append, self.log,
                  f"[relay] you are now talking to the {direction} as the {as_who}")

    def _stop_takeover(self):
        self.takeover = False
        self.takeover_dir = None
        try:
            self.recorder.stop()
        except Exception:
            pass
        if self.relay:
            self.relay.set_call_takeover(False)
        self.talk_recv_btn.configure(text="🎤  Talk to receiver", style="TButton", state="normal")
        self.talk_send_btn.configure(text="🎤  Talk to sender", style="TButton", state="normal")

    def play_recovered(self):
        r = self.relay
        if not r:
            messagebox.showinfo("Decrypt", "Start the relay and capture a message first.")
            return
        if not r.recovered:
            self.post(self.pill.set, "Brute-forcing…", WARN)
        sel = self.heard.curselection()
        pick = sel[0] if (sel and self._showing_messages) else None
        self._brute_begin()

        def work():
            recovered = r.recover_all()
            self.post(self._brute_ready, recovered, pick)
        threading.Thread(target=work, daemon=True).start()

    def start(self):
        mode = self.mode.get()
        fake_pcm, fake_rate = None, 16000
        if mode == "active":
            if self.rec_start is not None:
                messagebox.showerror("Fake recording", "Finish the recording first (press ■ Stop).")
                return
            self._alerted = -1
            path = self.fake_path.get()
            if self.fake_pcm_recorded:
                fake_pcm, fake_rate = self.fake_pcm_recorded, self.fake_rate_recorded
            elif path and not path.startswith("["):
                try:
                    fake_pcm, fake_rate, _, _ = audio.load_wav(path)
                except Exception as e:
                    messagebox.showerror("Fake recording", f"Cannot load that WAV:\n{e}")
                    return
        try:
            relay = InspectionRelay(int(self.lport.get()), self.dhost.get().strip(),
                                    int(self.dport.get()), mode,
                                    on_log=lambda t: self.post(self._append, self.log, t),
                                    fake_pcm=fake_pcm, fake_rate=fake_rate)
        except ValueError as e:
            messagebox.showerror("Settings", str(e))
            return
        self.relay, self._last_label = relay, ""
        self._last_frame_count = -1
        self._shown_sig = None
        self._showing_messages = False
        self.btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self._sync_decrypt_btn()
        self.pill.set(f"Listening on :{self.lport.get()}", WARN)
        self.shell.show("intercept")

        def run():
            try:
                relay.serve_once()
            except Exception as e:
                self.post(self._append, self.log, f"[relay] error: {e}")
                self.post(self.pill.set, "Error", BAD)
            self.post(self._relay_stopped)
        threading.Thread(target=run, daemon=True).start()

    def stop_relay(self):
        r = self.relay
        if not r:
            return
        self.stop_btn.configure(state="disabled")
        self.post(self._append, self.log, "[relay] stopping - the peers will disconnect; reconnect "
                  "them after you restart the relay (a new session resets the sequence numbers)")
        threading.Thread(target=r.stop, daemon=True).start()

    def _relay_stopped(self):
        if self.takeover:
            self._stop_takeover()
        if self.listening:
            self._stop_listen()
        self.btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        for rb in self.mode_btns:
            rb.configure(state="normal")
        self._mode_changed()


def run_peer():
    root = make_root()
    PeerApp(root)
    root.mainloop()


def run_relay():
    root = make_root()
    RelayApp(root)
    root.mainloop()
