import hashlib
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import audio
from .keys import passphrase_warning
from .peer import DEFAULT_PORT, Peer, VoiceMessage
from .relay import MODES, InspectionRelay, shannon_entropy

# Two-tone app shell: a dark navigation rail + a light content area, violet accent.
C = {"bg": "#f4f5f8", "panel": "#ffffff", "card": "#ffffff", "field": "#eef0f5",
     "button": "#e9ebf1", "hover": "#dfe2ea", "track": "#d9dce4", "border": "#e4e6ef",
     "fg": "#1b1e28", "secondary": "#5a6072", "muted": "#8b91a1", "faint": "#b9bdc9",
     "ink": "#ffffff", "rail": "#171a23", "rail2": "#1f2330", "rail_br": "#2b3040",
     "rail_fg": "#eaecf3", "rail_mut": "#8b90a3"}
ACCENT = "#7c5cff"
GOOD, BAD, WARN, MUTED = "#16a34a", "#e5484d", "#f59e0b", C["muted"]
ACCENTS = {"peer": ACCENT, "relay": ACCENT, "lab": ACCENT}
MAC = sys.platform == "darwin"
WIN = sys.platform == "win32"
MONO = ("Menlo", 12) if MAC else ("Consolas", 10)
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


def apply_theme(root) -> None:
    fam = tkfont.nametofont("TkDefaultFont").actual("family")
    base = 12 if MAC else 10
    F.update(base=(fam, base), small=(fam, base - 1), bold=(fam, base, "bold"),
             section=(fam, base, "bold"), nav=(fam, base), head=(fam, base + 7, "bold"),
             brand=(fam, base + 4, "bold"), value=(fam, base + 7, "bold"),
             timer=(MONO[0], base + 7), mono=MONO, mono_small=(MONO[0], MONO[1] - 1))
    st = ttk.Style(root)
    st.theme_use("clam")
    root.configure(bg=C["bg"])
    tint = _mix(ACCENT, "#ffffff", 0.80)
    st.configure(".", background=C["bg"], foreground=C["fg"], fieldbackground=C["field"],
                 bordercolor=C["border"], lightcolor=C["field"], darkcolor=C["field"],
                 troughcolor=C["field"], focuscolor=C["hover"], selectbackground=tint,
                 selectforeground=C["fg"], insertcolor=ACCENT, arrowcolor=C["secondary"], font=F["base"])
    st.configure("TFrame", background=C["bg"])
    st.configure("Panel.TFrame", background=C["panel"])
    st.configure("TLabel", background=C["bg"], foreground=C["fg"])
    st.configure("Dim.TLabel", background=C["bg"], foreground=C["muted"], font=F["small"])
    st.configure("Panel.TLabel", background=C["panel"], foreground=C["fg"])
    st.configure("PanelLabel.TLabel", background=C["panel"], foreground=C["secondary"], font=F["small"])
    st.configure("PanelMuted.TLabel", background=C["panel"], foreground=C["muted"], font=F["small"])
    st.configure("PanelSection.TLabel", background=C["panel"], foreground=C["fg"], font=F["section"])
    st.configure("PanelValue.TLabel", background=C["panel"], foreground=C["fg"], font=F["value"])
    st.configure("PanelTimer.TLabel", background=C["panel"], foreground=C["fg"], font=F["timer"])
    flat = dict(bordercolor=C["border"], lightcolor=C["button"], darkcolor=C["button"], relief="flat")
    st.configure("TButton", background=C["button"], foreground=C["fg"], padding=(14, 6), **flat)
    st.map("TButton", background=[("disabled", C["field"]), ("pressed", C["hover"]), ("active", C["hover"])],
           foreground=[("disabled", C["faint"])], lightcolor=[("active", C["hover"])],
           darkcolor=[("active", C["hover"])])
    st.configure("TEntry", padding=6, fieldbackground=C["field"], lightcolor=C["field"], darkcolor=C["field"])
    st.map("TEntry", fieldbackground=[("disabled", C["panel"])], foreground=[("disabled", C["faint"])],
           bordercolor=[("disabled", C["border"])])
    st.configure("Vertical.TScrollbar", background=C["button"], troughcolor=C["field"],
                 bordercolor=C["field"], lightcolor=C["button"], darkcolor=C["button"],
                 arrowcolor=C["muted"], relief="flat", gripcount=0)
    st.map("Vertical.TScrollbar", background=[("active", C["hover"])])
    for opt, val in (("*Listbox.background", C["field"]), ("*Listbox.foreground", C["fg"]),
                     ("*Listbox.selectBackground", tint), ("*Listbox.selectForeground", C["fg"]),
                     ("*Listbox.relief", "flat"), ("*Listbox.borderWidth", 0),
                     ("*Listbox.highlightThickness", 0), ("*Listbox.activeStyle", "none"),
                     ("*Text.background", C["field"]), ("*Text.foreground", C["fg"]),
                     ("*Text.insertBackground", C["fg"]), ("*Text.relief", "flat"),
                     ("*Text.borderWidth", 0), ("*Text.highlightThickness", 0),
                     ("*Text.selectBackground", tint), ("*Toplevel.background", C["bg"])):
        root.option_add(opt, val)


def _accent_styles(root, key: str) -> str:
    acc = ACCENTS[key]
    st = ttk.Style(root)
    k = key.capitalize()
    for name, colour in ((f"{k}.Accent.TButton", acc), (f"{k}.Danger.TButton", BAD)):
        st.configure(name, background=colour, foreground="#ffffff", font=F["bold"], padding=(18, 7),
                     relief="flat", borderwidth=0, bordercolor=colour, lightcolor=colour, darkcolor=colour,
                     focuscolor=colour)
        hi = _mix(colour, "#ffffff", 0.14)
        st.map(name, background=[("disabled", C["field"]), ("pressed", _mix(colour, "#000000", 0.12)),
                                 ("active", hi)],
               foreground=[("disabled", C["faint"])],
               bordercolor=[("disabled", C["border"]), ("active", hi)],
               lightcolor=[("disabled", C["field"]), ("active", hi)],
               darkcolor=[("disabled", C["field"]), ("active", hi)])
    st.configure(f"{k}.Seg.Toolbutton", background=C["field"], foreground=C["secondary"], padding=(14, 6),
                 anchor="center", relief="flat", borderwidth=0, bordercolor=C["border"],
                 lightcolor=C["field"], darkcolor=C["field"])
    st.map(f"{k}.Seg.Toolbutton", background=[("selected", acc), ("active", C["hover"])],
           foreground=[("selected", "#ffffff")], bordercolor=[("selected", acc)],
           lightcolor=[("selected", acc)], darkcolor=[("selected", acc)])
    st.configure(f"{k}.TEntry", fieldbackground=C["field"], padding=6, bordercolor=C["border"],
                 lightcolor=C["field"], darkcolor=C["field"])
    st.map(f"{k}.TEntry", bordercolor=[("focus", acc), ("disabled", C["border"])],
           lightcolor=[("focus", acc)], darkcolor=[("focus", acc)],
           fieldbackground=[("disabled", C["panel"])], foreground=[("disabled", C["faint"])])
    st.configure(f"{k}.TCheckbutton", background=C["panel"], foreground=C["secondary"], font=F["small"],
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


class SideStatus(tk.Frame):
    """Live connection status shown in the sidebar; keeps the .set(text, colour) API."""

    def __init__(self, master):
        super().__init__(master, bg=C["rail2"], highlightthickness=1,
                         highlightbackground=C["rail_br"], bd=0)
        self.dot = tk.Canvas(self, width=12, height=12, bg=C["rail2"], highlightthickness=0, bd=0)
        self.dot.pack(side="left", padx=(13, 9), pady=13)
        self._oval = self.dot.create_oval(1, 1, 11, 11, fill=MUTED, outline="")
        self.lbl = tk.Label(self, text="Idle", bg=C["rail2"], fg=C["rail_fg"], font=F["bold"],
                            anchor="w", justify="left", wraplength=150)
        self.lbl.pack(side="left", fill="x", expand=True, pady=13, padx=(0, 12))

    def set(self, text: str, colour: str) -> None:
        self.dot.itemconfigure(self._oval, fill=colour)
        self.lbl.configure(text=text, fg=C["rail_mut"] if colour == MUTED else C["rail_fg"])


class LevelMeter(tk.Canvas):
    PATTERN = (0.36, 0.73, 1.0, 0.64, 0.27, 0.5, 0.86, 0.45)

    def __init__(self, master, accent, bg=None, bars=24, height=20):
        bg = bg or C["panel"]
        super().__init__(master, width=bars * 6, height=height, bg=bg, highlightthickness=0, bd=0)
        self.bars, self.h, self.accent = bars, height, accent
        self.set(0)

    def set(self, level: float) -> None:
        self.delete("all")
        lit = round(max(0.0, min(1.0, level)) * self.bars)
        colour = self.accent if level < 0.65 else (WARN if level < 0.9 else BAD)
        for i in range(self.bars):
            hgt = max(4, self.PATTERN[i % len(self.PATTERN)] * self.h)
            x, y = i * 6 + 1.5, self.h / 2
            self.create_line(x, y - hgt / 2, x, y + hgt / 2, width=3, capstyle="round",
                             fill=colour if i < lit else C["track"])


def _logo(master, bg):
    cv = tk.Canvas(master, width=34, height=34, bg=bg, highlightthickness=0, bd=0)
    _round_rect(cv, 0, 0, 34, 34, 9, fill=ACCENT, outline="")
    cv.create_line(9, 25, 9, 10, 17, 19, 25, 10, 25, 25, fill="#ffffff", width=2,
                   joinstyle="round", capstyle="round")
    return cv


def _panel(master, title=None, fill="x", expand=False, pady=(0, 14), pad=(18, 16), side="top"):
    outer = tk.Frame(master, bg=C["panel"], highlightthickness=1, highlightbackground=C["border"],
                     highlightcolor=C["border"], bd=0)
    outer.pack(side=side, fill=fill, expand=expand, pady=pady)
    inner = ttk.Frame(outer, style="Panel.TFrame", padding=pad)
    inner.pack(fill="both", expand=True)
    if title:
        ttk.Label(inner, text=title, style="PanelSection.TLabel").pack(anchor="w", pady=(0, 10))
    return inner


def _side_stat(parent, title):
    f = tk.Frame(parent, bg=C["rail2"], highlightthickness=1, highlightbackground=C["rail_br"], bd=0)
    f.pack(fill="x", pady=(0, 8))
    inner = tk.Frame(f, bg=C["rail2"])
    inner.pack(fill="x", padx=13, pady=10)
    tk.Label(inner, text=title, bg=C["rail2"], fg=C["rail_mut"], font=F["small"]).pack(anchor="w")
    val = tk.Label(inner, text="—", bg=C["rail2"], fg=C["rail_fg"], font=F["value"])
    val.pack(anchor="w")
    note = tk.Label(inner, text="", bg=C["rail2"], fg=C["rail_mut"], font=F["small"])
    note.pack(anchor="w")
    return val, note


class Shell:
    """Sidebar app-shell: a dark nav rail (brand, live status, section nav) + a light
    content area with a header, switchable views and a persistent activity log."""

    def __init__(self, app, root, subtitle):
        self.app = app
        self.views, self.nav_btns, self._titles = {}, {}, {}
        self.active = None
        root.configure(bg=C["bg"])
        root.minsize(880, 580)

        rail = tk.Frame(root, bg=C["rail"], width=238)
        rail.pack(side="left", fill="y")
        rail.pack_propagate(False)
        self.rail = rail
        brand = tk.Frame(rail, bg=C["rail"])
        brand.pack(fill="x", padx=18, pady=(20, 16))
        _logo(brand, C["rail"]).pack(side="left")
        bt = tk.Frame(brand, bg=C["rail"])
        bt.pack(side="left", padx=(11, 0))
        tk.Label(bt, text="Mimic", bg=C["rail"], fg=C["rail_fg"], font=F["brand"]).pack(anchor="w")
        tk.Label(bt, text=subtitle, bg=C["rail"], fg=C["rail_mut"], font=F["small"]).pack(anchor="w")
        self.status = SideStatus(rail)
        self.status.pack(fill="x", padx=14, pady=(0, 18))
        self.nav_wrap = tk.Frame(rail, bg=C["rail"])
        self.nav_wrap.pack(fill="x", padx=14)
        foot = tk.Frame(rail, bg=C["rail"])
        foot.pack(side="bottom", fill="x", padx=18, pady=16)
        tk.Label(foot, text="This machine", bg=C["rail"], fg=C["rail_mut"], font=F["small"]).pack(anchor="w")
        tk.Label(foot, text=local_ip(), bg=C["rail"], fg=C["rail_fg"], font=F["mono_small"]).pack(anchor="w")

        main = tk.Frame(root, bg=C["bg"])
        main.pack(side="left", fill="both", expand=True)
        wrap = tk.Frame(main, bg=C["bg"])
        wrap.pack(fill="both", expand=True, padx=24, pady=20)
        head = tk.Frame(wrap, bg=C["bg"])
        head.pack(side="top", fill="x", pady=(0, 14))
        self.title_lbl = tk.Label(head, text="", bg=C["bg"], fg=C["fg"], font=F["head"])
        self.title_lbl.pack(side="left")
        logp = _panel(wrap, "Activity", side="bottom", pady=(14, 0))
        self.log = app._make_log(logp, height=5)
        self.log.pack(fill="both", expand=True)
        self.body = tk.Frame(wrap, bg=C["bg"])
        self.body.pack(side="top", fill="both", expand=True)
        self.body.grid_rowconfigure(0, weight=1)
        self.body.grid_columnconfigure(0, weight=1)

    def add_view(self, name, title):
        f = tk.Frame(self.body, bg=C["bg"])
        f.grid(row=0, column=0, sticky="nsew")
        self.views[name] = f
        self._titles[name] = title
        return f

    def add_nav(self, name, label):
        btn = tk.Frame(self.nav_wrap, bg=C["rail"], cursor="hand2")
        btn.pack(fill="x", pady=2)
        bar = tk.Frame(btn, bg=C["rail"], width=3)
        bar.pack(side="left", fill="y")
        lbl = tk.Label(btn, text=label, bg=C["rail"], fg=C["rail_mut"], font=F["nav"], anchor="w")
        lbl.pack(side="left", fill="x", expand=True, padx=(13, 10), pady=9)
        for w in (btn, lbl):
            w.bind("<Button-1>", lambda e, n=name: self.show(n))
        self.nav_btns[name] = (btn, bar, lbl)

    def show(self, name):
        self.views[name].tkraise()
        self.active = name
        self.title_lbl.configure(text=self._titles.get(name, name))
        for n, (btn, bar, lbl) in self.nav_btns.items():
            on = n == name
            bg = C["rail2"] if on else C["rail"]
            btn.configure(bg=bg)
            lbl.configure(bg=bg, fg=C["rail_fg"] if on else C["rail_mut"])
            bar.configure(bg=ACCENT if on else bg)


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
        root.title("Mimic - Peer")
        self.k = _accent_styles(root, "peer")
        self.accent = ACCENTS["peer"]
        self.peer = None
        self.recorder = audio.Recorder()
        self.player = audio.StreamPlayer()
        self.in_call = False
        self.rec_start = None
        self.received = []
        os.makedirs("received", exist_ok=True)
        self._build()

    def _build(self):
        k = self.k
        self.shell = Shell(self, self.root, "Encrypted voice · peer")
        self.pill = self.shell.status
        self.pill.set("Not connected", MUTED)
        self.log = self.shell.log
        self.shell.add_nav("connect", "Connection")
        self.shell.add_nav("voice", "Voice")
        self._build_connect(self.shell.add_view("connect", "Connection"), k)
        self._build_voice(self.shell.add_view("voice", "Voice messages"), k)
        self.shell.show("connect")
        self.root.geometry("980x660")
        self.root.protocol("WM_DELETE_WINDOW", self.quit)

    def _build_connect(self, parent, k):
        p = _panel(parent, "Session")
        g = ttk.Frame(p, style="Panel.TFrame")
        g.pack(fill="x")
        g.columnconfigure(1, weight=1)
        self.name = tk.StringVar(value=socket.gethostname().split(".")[0])
        self.role = tk.StringVar(value="listen")
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value=self.PORTS["listen"])
        self.passphrase = tk.StringVar()
        self.show_pass = tk.BooleanVar(value=False)

        def label(text, r, c=0):
            ttk.Label(g, text=text, style="PanelLabel.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 12), pady=6)

        label("Role", 0)
        seg = ttk.Frame(g, style="Panel.TFrame")
        seg.grid(row=0, column=1, columnspan=2, sticky="w", pady=6)
        for text, value in (("Listen · destination", "listen"), ("Connect · source", "connect")):
            ttk.Radiobutton(seg, text=text, value=value, variable=self.role, style=f"{k}.Seg.Toolbutton",
                            command=self._role_changed).pack(side="left", padx=(0, 6))
        self.start_btn = ttk.Button(g, text="Start", style=f"{k}.Accent.TButton", command=self.start)
        self.start_btn.grid(row=0, column=3, sticky="e", pady=6)
        label("Name", 1)
        ttk.Entry(g, textvariable=self.name, style=f"{k}.TEntry", width=22).grid(row=1, column=1, sticky="w")
        label("Port", 1, 2)
        ttk.Entry(g, textvariable=self.port, style=f"{k}.TEntry", width=8).grid(row=1, column=3, sticky="w")
        label("Peer / relay IP", 2)
        self.host_entry = ttk.Entry(g, textvariable=self.host, style=f"{k}.TEntry", width=22)
        self.host_entry.grid(row=2, column=1, sticky="w")
        self.host_hint = ttk.Label(g, text="", style="PanelMuted.TLabel")
        self.host_hint.grid(row=2, column=2, columnspan=2, sticky="w", padx=(12, 0))
        label("Shared PIN", 3)
        self.pass_entry = ttk.Entry(g, textvariable=self.passphrase, style=f"{k}.TEntry", show="•")
        self.pass_entry.grid(row=3, column=1, columnspan=2, sticky="we")
        ttk.Checkbutton(g, text="Show", variable=self.show_pass, style=f"{k}.TCheckbutton",
                        command=lambda: self.pass_entry.configure(show="" if self.show_pass.get() else "•")
                        ).grid(row=3, column=3, sticky="w", padx=(12, 0))
        self._role_changed()

        enc = _panel(parent, "Encryption")
        ttk.Label(enc, text="Shared PIN → PBKDF2 key stretching → AES-256-GCM (one authenticated cipher)",
                  style="PanelMuted.TLabel").pack(anchor="w", pady=(0, 10))
        self.chips = []
        chip = tk.Frame(enc, bg=C["field"], highlightthickness=1, highlightbackground=C["border"], bd=0)
        chip.pack(fill="x")
        head = tk.Frame(chip, bg=C["field"])
        head.pack(fill="x", padx=12, pady=(10, 0))
        n = tk.Label(head, text="AES", bg=C["field"], fg=C["muted"], font=F["small"])
        n.pack(side="left")
        tk.Label(head, text="AES-256-GCM", bg=C["field"], fg=C["secondary"],
                 font=F["small"]).pack(side="left", padx=(8, 0))
        v = tk.Label(chip, text="Waiting for a session", bg=C["field"], fg=C["muted"],
                     font=F["mono_small"], anchor="w")
        v.pack(fill="x", padx=12, pady=(4, 10))
        self.chips.append((chip, n, v))

    def _build_voice(self, parent, k):
        p = _panel(parent, "Record & send")
        vr = ttk.Frame(p, style="Panel.TFrame")
        vr.pack(fill="x")
        self.rec_btn = ttk.Button(vr, text="●  Record", style=f"{k}.Accent.TButton", width=14,
                                  command=self.toggle_record, state="disabled")
        self.rec_btn.pack(side="left")
        self.call_btn = ttk.Button(vr, text="📞  Call", width=12, command=self.toggle_call, state="disabled")
        self.call_btn.pack(side="left", padx=(8, 0))
        self.timer = ttk.Label(vr, text="00:00", style="PanelTimer.TLabel")
        self.timer.pack(side="left", padx=(16, 12))
        self.meter = LevelMeter(vr, self.accent, bg=C["panel"])
        self.meter.pack(side="left")
        self.file_btn = ttk.Button(vr, text="Send WAV file…", command=self.send_file, state="disabled")
        self.file_btn.pack(side="right")

        ib = _panel(parent, "Received", fill="both", expand=True)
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
                         on_stream=lambda b: self.player.feed(b))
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
            try:
                self.player.start()
                self.peer.start_call()
                self.recorder.start(on_block=self.peer.send_stream_block)
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                self._end_call()
                return
            self.in_call = True
            self.call_btn.configure(text="■  End call", style=f"{self.k}.Danger.TButton")
            self.rec_btn.configure(state="disabled")
            self.file_btn.configure(state="disabled")
            self.pill.set(f"On call · {self.peer.channel.peer_name}", GOOD)
            self._call_tick()
        else:
            self._end_call()

    def _end_call(self):
        self.in_call = False
        try:
            self.recorder.stop()
        except Exception:
            pass
        if self.peer:
            self.peer.stop_call()
        self.player.stop()
        self.meter.set(0)
        self.call_btn.configure(text="📞  Call", style="TButton")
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
    "observe": "Passive · forwards everything unchanged and measures the ciphertext (noise)",
    "crack": "Passive · brute-forces the shared PIN from the handshake, then decrypts the REAL voice · neither side notices",
    "forge": "Active · detects the sender (either direction), drops the real message, and injects a fake you record live · the receiver accepts it as genuine",
}


class RelayApp(_QueuedApp):
    def __init__(self, root: tk.Tk):
        super().__init__(root)
        root.title("Mimic - Man in the middle")
        k = self.k = _accent_styles(root, "relay")
        self.accent = ACCENTS["relay"]
        self.relay = None
        self._entropy_cache = (0, 0.0)
        self.recorder = audio.Recorder()
        self.udp_player = audio.StreamPlayer()
        self.listening = False
        self.takeover = False
        self.rec_start = None
        self.fake_pcm_recorded = None
        self.fake_rate_recorded = audio.SAMPLE_RATE
        self._alerted = -1
        self._last_frame_count = -1
        self._recovering = False
        self._shown_sig = None
        self._showing_messages = False
        self.shell = Shell(self, root, "Man in the middle · relay")
        self.pill = self.shell.status
        self.pill.set("Idle", MUTED)
        self.log = self.shell.log

        tele = tk.Frame(self.shell.rail, bg=C["rail"])
        tele.pack(fill="x", padx=14, pady=(20, 0))
        tk.Label(tele, text="TELEMETRY", bg=C["rail"], fg=C["rail_mut"], font=F["small"]).pack(anchor="w", pady=(0, 9))
        self.tiles = {}
        for key, title in (("frames", "Frames seen"), ("bytes", "Intercepted"), ("entropy", "Entropy")):
            val, note = _side_stat(tele, title)
            self.tiles[key] = (val, note)
        self.tiles["entropy"][1].configure(text="bits/byte · 8.000 = random")

        self.shell.add_nav("setup", "Setup")
        self.shell.add_nav("intercept", "Intercept")
        self._build_setup(self.shell.add_view("setup", "Relay setup"), k)
        self._build_intercept(self.shell.add_view("intercept", "Intercepted traffic"), k)
        self.shell.show("setup")
        self._mode_changed()
        root.geometry("1060x720")
        self._refresh()

    def _build_setup(self, parent, k):
        cfg = _panel(parent, "Relay")
        g = ttk.Frame(cfg, style="Panel.TFrame")
        g.pack(fill="x")
        self.lport = tk.StringVar(value=str(DEFAULT_PORT))
        self.dhost = tk.StringVar(value="127.0.0.1")
        self.dport = tk.StringVar(value=str(DEFAULT_PORT + 1))
        self.mode = tk.StringVar(value="observe")
        fields = [("Listen port", self.lport, 0, 0, 8), ("Destination IP", self.dhost, 0, 2, 18),
                  ("Destination port", self.dport, 1, 2, 8)]
        for text, var, r, c, w in fields:
            ttk.Label(g, text=text, style="PanelLabel.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 12), pady=6)
            ttk.Entry(g, textvariable=var, style=f"{k}.TEntry", width=w).grid(row=r, column=c + 1, sticky="w", padx=(0, 24))
        ttk.Label(g, text="Mode", style="PanelLabel.TLabel").grid(row=2, column=0, sticky="w", pady=6)
        seg = ttk.Frame(g, style="Panel.TFrame")
        seg.grid(row=2, column=1, columnspan=3, sticky="w", pady=6)
        self.mode_btns = []
        for m in MODES:
            rb = ttk.Radiobutton(seg, text=m, value=m, variable=self.mode, style=f"{k}.Seg.Toolbutton",
                                 command=self._mode_changed)
            rb.pack(side="left", padx=(0, 6))
            self.mode_btns.append(rb)
        self.mode_info = ttk.Label(g, text="", style="PanelMuted.TLabel", wraplength=560)
        self.mode_info.grid(row=3, column=1, columnspan=3, sticky="w", pady=(2, 0))

        fk = _panel(parent, "Forgery source")
        fake = ttk.Frame(fk, style="Panel.TFrame")
        fake.pack(fill="x")
        ttk.Label(fake, text="Fake recording", style="PanelLabel.TLabel").pack(side="left", padx=(0, 12))
        self.fake_path = tk.StringVar()
        self.fake_entry = ttk.Entry(fake, textvariable=self.fake_path, style=f"{k}.TEntry")
        self.fake_entry.pack(side="left", fill="x", expand=True)
        self.fake_rec_btn = ttk.Button(fake, text="●  Record", width=12, command=self.toggle_fake_record)
        self.fake_rec_btn.pack(side="left", padx=(8, 0))
        self.fake_timer = ttk.Label(fake, text="", style="PanelMuted.TLabel")
        self.fake_timer.pack(side="left", padx=(8, 0))
        self.fake_btn = ttk.Button(fake, text="Browse…", command=self._browse_fake)
        self.fake_btn.pack(side="left", padx=(8, 0))
        self.voice_btn = ttk.Button(fake, text="Forge in sender's voice", command=self.forge_senders_voice)
        self.voice_btn.pack(side="left", padx=(8, 0))

        foot = ttk.Frame(parent, style="TFrame")
        foot.pack(fill="x", pady=(2, 0))
        self.btn = ttk.Button(foot, text="Start relay", style=f"{k}.Accent.TButton", command=self.start)
        self.btn.pack(side="right")
        self.stop_btn = ttk.Button(foot, text="Stop relay", command=self.stop_relay, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 8))
        ttk.Label(foot, text="One mode per run — stop the relay to switch mode",
                  style="Dim.TLabel").pack(side="left")

    def _build_intercept(self, parent, k):
        heard = _panel(parent, "Intercepted voice", fill="both", expand=True)
        hr = ttk.Frame(heard, style="Panel.TFrame")
        hr.pack(fill="both", expand=True)
        wrap, self.heard = _listbox(hr, 6)
        wrap.pack(side="left", fill="both", expand=True)
        self.heard.bind("<Double-Button-1>", lambda e: self.play_intercepted())
        hb = ttk.Frame(hr, style="Panel.TFrame")
        hb.pack(side="left", padx=(12, 0), anchor="n")
        ttk.Button(hb, text="▶  Noise", command=self.play_intercepted).pack(fill="x")
        self.decrypt_btn = ttk.Button(hb, text="▶  Decrypted", command=self.play_recovered, state="disabled")
        self.decrypt_btn.pack(fill="x", pady=(8, 0))
        self.listen_btn = ttk.Button(hb, text="🎧  Listen call", command=self.toggle_listen, state="disabled")
        self.listen_btn.pack(fill="x", pady=(8, 0))
        self.takeover_btn = ttk.Button(hb, text="🎤  Take over call", command=self.toggle_takeover, state="disabled")
        self.takeover_btn.pack(fill="x", pady=(8, 0))
        ttk.Button(hb, text="■  Stop", command=audio.stop_playback).pack(fill="x", pady=(8, 0))

    def _browse_fake(self):
        p = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")], initialdir="received")
        if p:
            self.fake_path.set(p)
            self.fake_pcm_recorded = None

    def _live_forge(self):
        r = self.relay
        return bool(r and self.mode.get() == "forge"
                    and getattr(r, "source_transmitting", False))

    def forge_senders_voice(self):
        r = self.relay
        if not r or self.mode.get() != "forge":
            return
        if not getattr(r, "source_transmitting", False):
            messagebox.showinfo("Forge", "Wait until the source is transmitting (a message is being "
                                "intercepted), then click this to inject it back in the sender's own voice.")
            return
        self.post(self._append, self.log, "[relay] forging a fake in the sender's own voice…")
        threading.Thread(target=r.inject_in_senders_voice, daemon=True).start()

    def toggle_fake_record(self):
        if self.rec_start is None:
            try:
                self.recorder.start()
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
        self.mode_info.configure(text=MODE_INFO.get(mode, ""), foreground=C["muted"] if mode == "observe" else WARN)
        state = "normal" if mode == "forge" else "disabled"
        for w in (self.fake_entry, self.fake_btn, self.fake_rec_btn, self.voice_btn):
            w.configure(state=state)
        if hasattr(self, "decrypt_btn"):
            st = "normal" if mode in ("crack", "forge") else "disabled"
            self.decrypt_btn.configure(state=st)
            self.listen_btn.configure(state=st)
            self.takeover_btn.configure(state="normal" if mode == "forge" else "disabled")

    def _refresh(self):
        r = self.relay
        if r:
            items = list(r.intercepted)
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
        if not r or not r.intercepted:
            return
        sel = self.heard.curselection()
        m = r.intercepted[sel[0]] if (sel and not self._showing_messages) else r.intercepted[-1]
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
            self.post(self._append, self.log, "[relay] listening to the live call (decrypted in real time)…")
        else:
            self._stop_listen()

    def _stop_listen(self):
        self.listening = False
        if self.relay:
            self.relay.on_udp_audio = lambda d, pcm: None
        self.udp_player.stop()
        self.listen_btn.configure(text="🎧  Listen call")

    def toggle_takeover(self):
        r = self.relay
        if not r or self.mode.get() != "forge":
            return
        if not self.takeover:
            if not getattr(r, "call_active", False):
                messagebox.showinfo("Take over", "Wait for a live call to start, then take it over.")
                return
            if r.aes_key is None:
                messagebox.showinfo("Take over", "Press 🎧 Listen call first so the PIN is cracked, then take over.")
                return
            try:
                if not self.listening:
                    self.udp_player.start()
                    r.on_udp_audio = lambda d, pcm: self.udp_player.feed(pcm)
                    self.listening = True
                    self.listen_btn.configure(text="■  Stop listening")
                self.recorder.start(on_block=r.inject_call_block)
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                return
            r.set_call_takeover(True)
            self.takeover = True
            self.takeover_btn.configure(text="■  Stop talking", style=f"{self.k}.Danger.TButton")
            self.post(self._append, self.log, "[relay] you are now speaking to the receiver as the sender")
        else:
            self._stop_takeover()

    def _stop_takeover(self):
        self.takeover = False
        try:
            self.recorder.stop()
        except Exception:
            pass
        if self.relay:
            self.relay.set_call_takeover(False)
        self.takeover_btn.configure(text="🎤  Take over call", style="TButton")

    def play_recovered(self):
        r = self.relay
        if not r:
            return
        self.post(self._append, self.log, "[relay] brute-forcing the PIN and decrypting…")
        if not r.recovered:
            self.post(self.pill.set, "Brute-forcing…", WARN)
        sel = self.heard.curselection()
        pick = sel[0] if (sel and self._showing_messages) else None

        def work():
            recovered = r.recover_all()
            if not recovered:
                return
            idx = pick if (pick is not None and pick < len(recovered)) else -1
            direction, pcm, rate = recovered[idx]
            self.post(self._append, self.log,
                      f"[relay] playing the DECRYPTED real voice ({direction}, "
                      f"{len(pcm) / 2 / rate:.1f}s) - recovered with the cracked PIN {r.cracked_pin}")
            audio.play(pcm, rate)
        threading.Thread(target=work, daemon=True).start()

    def start(self):
        mode = self.mode.get()
        fake_pcm, fake_rate = None, 16000
        if mode == "forge":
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
        for rb in self.mode_btns:
            rb.configure(state="disabled")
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
