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
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import audio
from .keys import passphrase_warning
from .peer import DEFAULT_PORT, Peer, VoiceMessage
from .relay import MODES, InspectionRelay, shannon_entropy

# "Hacker console": a near-black canvas, one phosphor-green accent, mono readouts.
C = {"bg": "#0b0c0f", "panel": "#121318", "field": "#171920", "line": "#23262f",
     "border": "#23262f", "hover": "#1c1f27", "track": "#2a2e38", "fg": "#eceef2",
     "secondary": "#9aa0ad", "muted": "#6b7280", "faint": "#454a55", "ink": "#0b0c0f",
     "card": "#121318"}
ACCENT = "#35e07a"
GOOD, BAD, WARN, MUTED = "#35e07a", "#ff5c5c", "#ffb020", C["muted"]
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
             cap=(fam, base - 2), mono_cap=(MONO[0], base - 2), tab=(fam, base), section=(fam, base - 1, "bold"),
             head=(fam, base + 6, "bold"), word=(fam, base + 6, "bold"),
             value=(MONO[0], base + 5), timer=(MONO[0], base + 14),
             mono=MONO, mono_small=(MONO[0], MONO[1] - 1))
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
            hgt = max(2, l * (self.h - 8))
            col = (self.accent if l < 0.85 else BAD) if l > 0.02 else C["track"]
            self.create_line(x, mid - hgt / 2, x, mid + hgt / 2, width=2, capstyle="round", fill=col)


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


def _group(master, title=None, fill="x", expand=False, pady=(0, 16), pad=(20, 18), side="top"):
    f = tk.Frame(master, bg=C["panel"], highlightthickness=0, bd=0)
    f.pack(side=side, fill=fill, expand=expand, pady=pady)
    inner = ttk.Frame(f, style="Panel.TFrame", padding=pad)
    inner.pack(fill="both", expand=True)
    if title:
        hdr = ttk.Frame(inner, style="Panel.TFrame")
        hdr.pack(anchor="w", pady=(0, 12))
        ttk.Label(hdr, text="▸", style="SecChevron.TLabel").pack(side="left", padx=(0, 7))
        ttk.Label(hdr, text=title.upper(), style="SecHead.TLabel").pack(side="left")
    return inner


def _field(parent, label):
    cell = ttk.Frame(parent, style="Panel.TFrame")
    ttk.Label(cell, text=label, style="Cap.TLabel").pack(anchor="w", pady=(0, 5))
    return cell


class Console:
    """Header (wordmark + status) · horizontal tabs · switchable body · a log."""

    def __init__(self, app, root, subtitle):
        self.app = app
        self.views, self.tabs, self._titles = {}, {}, {}
        self.active = None
        root.configure(bg=C["bg"])
        root.minsize(860, 580)
        outer = tk.Frame(root, bg=C["bg"])
        outer.pack(fill="both", expand=True)
        hd = tk.Frame(outer, bg=C["bg"])
        hd.pack(fill="x", padx=28, pady=(22, 0))
        left = tk.Frame(hd, bg=C["bg"])
        left.pack(side="left")
        tk.Label(left, text="mimic", bg=C["bg"], fg=C["fg"], font=F["word"]).pack(side="left")
        self.cursor = tk.Label(left, text="█", bg=C["bg"], fg=ACCENT, font=F["word"])
        self.cursor.pack(side="left", padx=(3, 0))
        tk.Label(left, text=subtitle, bg=C["bg"], fg=C["muted"], font=F["cap"]).pack(side="left", padx=(12, 0), pady=(7, 0))
        self._blink()
        self.status = StatusDot(hd)
        self.status.pack(side="right", pady=(4, 0))
        self.tabwrap = tk.Frame(outer, bg=C["bg"])
        self.tabwrap.pack(fill="x", padx=28, pady=(18, 0))
        tk.Frame(outer, bg=C["line"], height=1).pack(fill="x", pady=(12, 0))
        wrap = tk.Frame(outer, bg=C["bg"])
        wrap.pack(fill="both", expand=True, padx=28, pady=(20, 24))
        self.titlbl = tk.Label(wrap, text="", bg=C["bg"], fg=C["fg"], font=F["head"])
        self.titlbl.pack(anchor="w", pady=(0, 16))
        logp = _group(wrap, "Activity", side="bottom", pady=(16, 0))
        self.log = app._make_log(logp, height=4)
        self.log.pack(fill="both", expand=True)
        self.body = tk.Frame(wrap, bg=C["bg"])
        self.body.pack(side="top", fill="both", expand=True)
        self.body.grid_rowconfigure(0, weight=1)
        self.body.grid_columnconfigure(0, weight=1)

    def _blink(self):
        try:
            self.cursor.configure(fg=C["bg"] if self.cursor.cget("fg") == ACCENT else ACCENT)
            self.cursor.after(530, self._blink)
        except tk.TclError:
            pass

    def add_view(self, name, title):
        f = tk.Frame(self.body, bg=C["bg"])
        f.grid(row=0, column=0, sticky="nsew")
        self.views[name] = f
        self._titles[name] = title
        return f

    def add_tab(self, name, label):
        wrap = tk.Frame(self.tabwrap, bg=C["bg"], cursor="hand2")
        wrap.pack(side="left", padx=(0, 24))
        lbl = tk.Label(wrap, text=label, bg=C["bg"], fg=C["muted"], font=F["tab"])
        lbl.pack(anchor="w")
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
        self.shell = Console(self, self.root, f"peer · {local_ip()}")
        self.pill = self.shell.status
        self.pill.set("not connected", MUTED)
        self.log = self.shell.log
        self.shell.add_tab("connect", "Connect")
        self.shell.add_tab("voice", "Voice")
        self._build_connect(self.shell.add_view("connect", "Connection"), k)
        self._build_voice(self.shell.add_view("voice", "Voice messages"), k)
        self.shell.show("connect")
        self.root.geometry("940x660")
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
        self.call_btn = ttk.Button(vr, text="📞  Call", width=12, command=self.toggle_call, state="disabled")
        self.call_btn.pack(side="right", padx=(0, 10))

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
        self.shell = Console(self, root, f"man in the middle · {local_ip()}")
        self.pill = self.shell.status
        self.pill.set("idle", MUTED)
        self.log = self.shell.log

        self.shell.add_tab("setup", "Relay")
        self.shell.add_tab("intercept", "Intercept")
        self._build_setup(self.shell.add_view("setup", "Relay setup"), k)
        self._build_intercept(self.shell.add_view("intercept", "Intercepted traffic"), k)
        self.shell.show("setup")
        self._mode_changed()
        root.geometry("1000x720")
        self._refresh()

    def _build_setup(self, parent, k):
        cfg = _group(parent, "Relay")
        row = ttk.Frame(cfg, style="Panel.TFrame")
        row.pack(fill="x")
        self.lport = tk.StringVar(value=str(DEFAULT_PORT))
        self.dhost = tk.StringVar(value="127.0.0.1")
        self.dport = tk.StringVar(value=str(DEFAULT_PORT + 1))
        self.mode = tk.StringVar(value="observe")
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
            rb = ttk.Radiobutton(seg, text=m, value=m, variable=self.mode, style=f"{k}.Seg.Toolbutton",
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

        foot = ttk.Frame(parent, style="TFrame")
        foot.pack(fill="x", pady=(2, 0))
        self.btn = ttk.Button(foot, text="Start relay", style=f"{k}.Accent.TButton", command=self.start)
        self.btn.pack(side="right")
        self.stop_btn = ttk.Button(foot, text="Stop relay", command=self.stop_relay, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 10))
        ttk.Label(foot, text="One mode per run — stop the relay to switch mode", style="Dim.TLabel").pack(side="left")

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
        self.takeover_btn = ttk.Button(hb, text="🎤  Take over call", command=self.toggle_takeover)
        self.pb_stop_btn = ttk.Button(hb, text="■  Stop", command=audio.stop_playback)
        self._intercept_btns = [self.decrypt_btn, self.listen_btn, self.takeover_btn, self.pb_stop_btn]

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
        self.brute_cand = tk.Label(inner, text="00000", bg=C["panel"], fg=WARN, font=F["timer"])
        self.brute_cand.pack(anchor="w")
        self.brute_sub = tk.Label(inner, text="spraying every PIN at the handshake until the key falls out…",
                                  bg=C["panel"], fg=C["muted"], font=F["cap"])
        self.brute_sub.pack(anchor="w", pady=(2, 12))
        self.brute_bar = tk.Canvas(inner, height=6, bg=C["track"], highlightthickness=0, bd=0)
        self.brute_bar.pack(fill="x")
        self._brute_fill = self.brute_bar.create_rectangle(0, 0, 0, 6, fill=WARN, outline="")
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
            self._brute_play()
        elif getattr(r, "_crack_failed", False):
            self._brute_end("no PIN", "not a short PIN — the passphrase held", BAD, "-" * digits, 1.0)
        else:
            self._brute_end("waiting", "no handshake captured yet — connect the peers",
                            MUTED, "·" * digits, 0.0)

    def _brute_render(self, frac, tries, pin, digits=5):
        w = self.brute_bar.winfo_width() or 1
        self.brute_bar.coords(self._brute_fill, 0, 0, int(w * frac), 6)
        total = max(getattr(self.relay, "crack_total", 10 ** digits) if self.relay else 10 ** digits, 1)
        if pin is None:
            self.brute_cand.configure(text=f"{random.randint(0, total - 1):0{digits}d}", fg=WARN)
            self.brute_bar.itemconfigure(self._brute_fill, fill=WARN)
            self.brute_panel.configure(highlightbackground=WARN, highlightcolor=WARN)
            self.brute_state.configure(text="running", fg=WARN)
            self.brute_stat.configure(text=f"{tries:,} / {total:,} keys tried")
        else:
            self.brute_cand.configure(text=pin, fg=GOOD)
            self.brute_bar.itemconfigure(self._brute_fill, fill=GOOD)
            self.brute_panel.configure(highlightbackground=GOOD, highlightcolor=GOOD)
            self.brute_state.configure(text="cracked", fg=GOOD)
            self.brute_stat.configure(text=f"PIN recovered after {tries:,} keys · AES-256 key exposed")

    def _brute_end(self, state, stat, colour, cand, frac):
        w = self.brute_bar.winfo_width() or 1
        self.brute_bar.coords(self._brute_fill, 0, 0, int(w * frac), 6)
        self.brute_bar.itemconfigure(self._brute_fill, fill=colour)
        self.brute_panel.configure(highlightbackground=colour, highlightcolor=colour)
        self.brute_cand.configure(text=cand, fg=colour)
        self.brute_state.configure(text=state, fg=colour)
        self.brute_stat.configure(text=stat)

    def _brute_play(self):
        recovered = self._brute_recovered
        if not recovered:
            self.post(self._append, self.log, "[relay] nothing decrypted yet — capture a message first")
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
        if hasattr(self, "_intercept_btns"):
            self._brute_hide()
            if mode == "observe":
                visible = []
            elif mode == "crack":
                visible = [self.decrypt_btn, self.listen_btn, self.pb_stop_btn]
            else:
                visible = [self.decrypt_btn, self.listen_btn, self.takeover_btn, self.pb_stop_btn]
            for w in self._intercept_btns:
                w.pack_forget()
            for w in visible:
                w.configure(state="normal")
                w.pack(fill="x", pady=(8, 0))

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
