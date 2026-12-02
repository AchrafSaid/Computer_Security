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

from . import sound
from .kdf import passphrase_warning
from .endpoint import DEFAULT_PORT, Peer, VoiceMessage
from .interceptor import MODES, InspectionRelay, shannon_entropy

C = {"bg": "#f5f6f8", "card": "#ffffff", "field": "#eef1f5", "button": "#e8ebf0",
     "hover": "#dde2ea", "border": "#dde1e8", "fg": "#1b1f2a", "secondary": "#586072",
     "muted": "#8a92a2", "faint": "#bcc3cf", "ink": "#ffffff"}
ACCENT = "#4f46e5"
GOOD, BAD, WARN, MUTED = "#15a34a", "#dc2626", "#d97706", C["muted"]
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
             section=(fam, base, "bold"), title=(fam, base + 6, "bold"),
             value=(fam, base + 8, "bold"), mono=MONO, mono_small=(MONO[0], MONO[1] - 1),
             timer=(MONO[0], base + 8, "bold"))
    st = ttk.Style(root)
    st.theme_use("clam")
    root.configure(bg=C["bg"])
    st.configure(".", background=C["bg"], foreground=C["fg"], fieldbackground=C["field"],
                 bordercolor=C["border"], lightcolor=C["field"], darkcolor=C["field"],
                 troughcolor=C["field"], focuscolor=C["hover"], selectbackground=C["hover"],
                 selectforeground=C["fg"], insertcolor=ACCENT, arrowcolor=C["secondary"], font=F["base"])
    st.configure("TFrame", background=C["bg"])
    st.configure("Card.TFrame", background=C["card"])
    st.configure("TLabel", background=C["bg"])
    st.configure("Title.TLabel", font=F["title"], foreground=ACCENT)
    st.configure("Sub.TLabel", foreground=C["secondary"], font=F["small"])
    st.configure("Card.TLabel", background=C["card"])
    st.configure("Label.Card.TLabel", background=C["card"], foreground=C["secondary"], font=F["small"])
    st.configure("Muted.Card.TLabel", background=C["card"], foreground=C["muted"], font=F["small"])
    st.configure("Section.Card.TLabel", background=C["card"], foreground=C["fg"], font=F["section"])
    st.configure("Value.Card.TLabel", background=C["card"], foreground=C["fg"], font=F["value"])
    st.configure("Timer.Card.TLabel", background=C["card"], foreground=C["fg"], font=F["timer"])
    flat = dict(bordercolor=C["border"], lightcolor=C["button"], darkcolor=C["button"], relief="flat")
    st.configure("TButton", background=C["button"], foreground=C["fg"], padding=(16, 5), **flat)
    st.map("TButton", background=[("disabled", C["field"]), ("pressed", C["hover"]), ("active", C["hover"])],
           foreground=[("disabled", C["faint"])], lightcolor=[("active", C["hover"])],
           darkcolor=[("active", C["hover"])])
    st.configure("TEntry", padding=5, lightcolor=C["border"], darkcolor=C["border"], foreground=C["fg"])
    st.map("TEntry", fieldbackground=[("disabled", C["bg"])], foreground=[("disabled", C["faint"])],
           bordercolor=[("disabled", C["border"])])
    st.configure("TCombobox", background=C["button"], padding=5, lightcolor=C["border"], darkcolor=C["border"])
    st.map("TCombobox", fieldbackground=[("readonly", C["field"])], foreground=[("readonly", C["fg"])],
           selectbackground=[("readonly", C["field"])], selectforeground=[("readonly", C["fg"])],
           background=[("active", C["hover"])])
    st.configure("Vertical.TScrollbar", background=C["button"], troughcolor=C["field"],
                 bordercolor=C["field"], lightcolor=C["button"], darkcolor=C["button"],
                 arrowcolor=C["secondary"], relief="flat", gripcount=0)
    st.map("Vertical.TScrollbar", background=[("active", C["hover"])])
    rows = tkfont.Font(font=F["base"]).metrics("linespace")
    st.configure("Treeview", background=C["field"], fieldbackground=C["field"], borderwidth=0,
                 rowheight=int(rows * 1.55), lightcolor=C["field"], darkcolor=C["field"])
    st.configure("Treeview.Heading", background=C["card"], foreground=C["secondary"], relief="flat",
                 padding=(8, 4), font=F["small"], lightcolor=C["card"], darkcolor=C["card"])
    st.map("Treeview", background=[("selected", C["hover"])])
    st.map("Treeview.Heading", background=[("active", C["card"])])
    for opt, val in (("*Listbox.background", C["field"]), ("*Listbox.foreground", C["fg"]),
                     ("*Listbox.selectBackground", C["hover"]), ("*Listbox.selectForeground", C["fg"]),
                     ("*Listbox.relief", "flat"), ("*Listbox.borderWidth", 0),
                     ("*Listbox.highlightThickness", 0), ("*Listbox.activeStyle", "none"),
                     ("*Text.background", C["field"]), ("*Text.foreground", C["fg"]),
                     ("*Text.insertBackground", ACCENT), ("*Text.relief", "flat"),
                     ("*Text.borderWidth", 0), ("*Text.highlightThickness", 0),
                     ("*Text.selectBackground", C["hover"]), ("*Toplevel.background", C["bg"]),
                     ("*TCombobox*Listbox.background", C["field"]),
                     ("*TCombobox*Listbox.foreground", C["fg"]),
                     ("*TCombobox*Listbox.selectBackground", C["hover"])):
        root.option_add(opt, val)


def _accent_styles(root, key: str) -> str:
    acc = ACCENTS[key]
    st = ttk.Style(root)
    k = key.capitalize()
    for name, colour in ((f"{k}.Accent.TButton", acc), (f"{k}.Danger.TButton", BAD)):
        st.configure(name, background=colour, foreground=C["ink"], font=F["bold"], padding=(20, 7),
                     bordercolor=colour, lightcolor=colour, darkcolor=colour)
        hi = _mix(colour, "#ffffff", 0.15)
        st.map(name, background=[("disabled", C["field"]), ("pressed", _mix(colour, "#000000", 0.12)),
                                 ("active", hi)],
               foreground=[("disabled", C["faint"])],
               bordercolor=[("disabled", C["border"]), ("active", hi)],
               lightcolor=[("disabled", C["field"]), ("active", hi)],
               darkcolor=[("disabled", C["field"]), ("active", hi)])
    sel = _mix(acc, "#ffffff", 0.86)
    st.configure(f"{k}.Seg.Toolbutton", background=C["field"], foreground=C["secondary"], padding=(16, 5),
                 anchor="center", bordercolor=C["border"], lightcolor=C["field"], darkcolor=C["field"])
    st.map(f"{k}.Seg.Toolbutton", background=[("selected", sel), ("active", C["button"])],
           foreground=[("selected", acc)], bordercolor=[("selected", acc)],
           lightcolor=[("selected", sel)], darkcolor=[("selected", sel)])
    st.configure(f"{k}.TEntry")
    st.map(f"{k}.TEntry", bordercolor=[("focus", acc), ("disabled", C["border"])],
           fieldbackground=[("disabled", C["bg"])], foreground=[("disabled", C["faint"])])
    st.configure(f"{k}.TCheckbutton", background=C["card"], foreground=C["secondary"], font=F["small"],
                 indicatorcolor=C["field"], indicatorbackground=C["field"])
    st.map(f"{k}.TCheckbutton", indicatorcolor=[("selected", acc)], background=[("active", C["card"])])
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


class Pill(tk.Canvas):
    def __init__(self, master, bg=C["bg"]):
        self.font = tkfont.Font(font=F["small"])
        h = self.font.metrics("linespace") + 10
        super().__init__(master, height=h, width=40, bg=bg, highlightthickness=0, bd=0)
        self.h = h

    def set(self, text: str, colour: str) -> None:
        self.delete("all")
        h = self.h
        w = self.font.measure(text) + 34
        self.configure(width=w)
        _round_rect(self, 1, 2, w - 1, h - 2, (h - 4) / 2, fill=_mix(colour, C["bg"], 0.86), outline="")
        self.create_oval(12, h / 2 - 4, 20, h / 2 + 4, fill=colour, outline="")
        self.create_text(28, h / 2, text=text, anchor="w", fill=C["fg"], font=self.font)


class LevelMeter(tk.Canvas):
    PATTERN = (0.36, 0.73, 1.0, 0.64, 0.27, 0.5, 0.86, 0.45)

    def __init__(self, master, accent, bars=24, height=20):
        super().__init__(master, width=bars * 6, height=height, bg=C["card"], highlightthickness=0, bd=0)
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
                             fill=colour if i < lit else C["border"])


def _logo(master, accent):
    cv = tk.Canvas(master, width=36, height=36, bg=C["bg"], highlightthickness=0, bd=0)
    _round_rect(cv, 0, 0, 36, 36, 11, fill=accent, outline="")
    for x, hgt in ((8, 8), (13, 16), (18, 22), (23, 14), (28, 7)):
        cv.create_line(x, 18 - hgt / 2, x, 18 + hgt / 2, fill=C["ink"], width=3, capstyle="round")
    return cv


def _header(master, accent, subtitle):
    h = ttk.Frame(master, padding=(16, 14, 16, 12))
    h.pack(fill="x")
    _logo(h, accent).pack(side="left")
    t = ttk.Frame(h, padding=(12, 0, 0, 0))
    t.pack(side="left")
    ttk.Label(t, text="CipherCall", style="Title.TLabel").pack(anchor="w")
    ttk.Label(t, text=subtitle, style="Sub.TLabel").pack(anchor="w")
    pill = Pill(h)
    pill.pack(side="right")
    return pill


def _card(master, title, fill="x", expand=False, pady=(0, 12), padding=(16, 14, 16, 14), padx=16):
    outer = tk.Frame(master, bg=C["card"], highlightthickness=1, highlightbackground=C["border"],
                     highlightcolor=C["border"], bd=0)
    outer.pack(fill=fill, expand=expand, padx=padx, pady=pady)
    inner = ttk.Frame(outer, style="Card.TFrame", padding=padding)
    inner.pack(fill="both", expand=True)
    if title:
        ttk.Label(inner, text=title, style="Section.Card.TLabel").pack(anchor="w", pady=(0, 10))
    return inner


def _tile(master, title, accent):
    f = tk.Frame(master, bg=C["card"], highlightthickness=1, highlightbackground=C["border"], bd=0)
    inner = ttk.Frame(f, style="Card.TFrame", padding=(16, 12))
    inner.pack(fill="both", expand=True)
    ttk.Label(inner, text=title, style="Label.Card.TLabel").pack(anchor="w")
    val = ttk.Label(inner, text="-", style="Value.Card.TLabel")
    val.pack(anchor="w", pady=(4, 0))
    note = ttk.Label(inner, text="", style="Muted.Card.TLabel")
    note.pack(anchor="w")
    return f, val, note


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
        root.title("CipherCall - Peer")
        self.k = _accent_styles(root, "peer")
        self.accent = ACCENTS["peer"]
        self.peer = None
        self.recorder = sound.Recorder()
        self.player = sound.StreamPlayer()
        self.in_call = False
        self.rec_start = None
        self.received = []
        os.makedirs("received", exist_ok=True)
        self._build()

    def _build(self):
        k = self.k
        self.pill = _header(self.root, self.accent, f"Peer · encrypted voice & calls · this device {local_ip()}")
        self.pill.set("Offline", MUTED)

        conn = _card(self.root, "Connection")
        g = ttk.Frame(conn, style="Card.TFrame")
        g.pack(fill="x")
        g.columnconfigure(1, weight=1)
        self.name = tk.StringVar(value=socket.gethostname().split(".")[0])
        self.role = tk.StringVar(value="listen")
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value=self.PORTS["listen"])
        self.passphrase = tk.StringVar()
        self.show_pass = tk.BooleanVar(value=False)

        def label(text, r, c=0):
            ttk.Label(g, text=text, style="Label.Card.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 12), pady=5)

        label("Direction", 0)
        seg = ttk.Frame(g, style="Card.TFrame")
        seg.grid(row=0, column=1, columnspan=2, sticky="w", pady=5)
        for text, value in (("Receive · destination", "listen"), ("Dial · source", "connect")):
            ttk.Radiobutton(seg, text=text, value=value, variable=self.role, style=f"{k}.Seg.Toolbutton",
                            command=self._role_changed).pack(side="left")
        self.start_btn = ttk.Button(g, text="Connect", style=f"{k}.Accent.TButton", command=self.start)
        self.start_btn.grid(row=0, column=3, sticky="e", pady=5)
        label("Display name", 1)
        ttk.Entry(g, textvariable=self.name, style=f"{k}.TEntry", width=22).grid(row=1, column=1, sticky="w")
        label("Port", 1, 2)
        ttk.Entry(g, textvariable=self.port, style=f"{k}.TEntry", width=8).grid(row=1, column=3, sticky="w")
        label("Peer / relay address", 2)
        self.host_entry = ttk.Entry(g, textvariable=self.host, style=f"{k}.TEntry", width=22)
        self.host_entry.grid(row=2, column=1, sticky="w")
        self.host_hint = ttk.Label(g, text="", style="Muted.Card.TLabel")
        self.host_hint.grid(row=2, column=2, columnspan=2, sticky="w")
        label("Pairing PIN", 3)
        self.pass_entry = ttk.Entry(g, textvariable=self.passphrase, style=f"{k}.TEntry", show="•")
        self.pass_entry.grid(row=3, column=1, columnspan=2, sticky="we")
        ttk.Checkbutton(g, text="Show", variable=self.show_pass, style=f"{k}.TCheckbutton",
                        command=lambda: self.pass_entry.configure(show="" if self.show_pass.get() else "•")
                        ).grid(row=3, column=3, sticky="w", padx=(12, 0))
        self._role_changed()

        pipe = _card(self.root, "Session security")
        ttk.Label(pipe, text="Pairing PIN → PBKDF2 key stretching → AES-256-GCM (one authenticated cipher)",
                  style="Muted.Card.TLabel").pack(anchor="w", pady=(0, 10))
        row = ttk.Frame(pipe, style="Card.TFrame")
        row.pack(fill="x")
        self.chips = []
        chip = tk.Frame(row, bg=C["field"], highlightthickness=1, highlightbackground=C["border"], bd=0)
        chip.pack(side="left", fill="x", expand=True)
        head = tk.Frame(chip, bg=C["field"])
        head.pack(fill="x", padx=12, pady=(8, 0))
        n = tk.Label(head, text="AES", bg=C["field"], fg=C["muted"], font=F["small"])
        n.pack(side="left")
        tk.Label(head, text="AES-256-GCM", bg=C["field"], fg=C["secondary"],
                 font=F["small"]).pack(side="left", padx=(8, 0))
        v = tk.Label(chip, text="Waiting for a session", bg=C["field"], fg=C["muted"],
                     font=F["mono_small"], anchor="w")
        v.pack(fill="x", padx=12, pady=(4, 8))
        self.chips.append((chip, n, v))

        voice = _card(self.root, "Messages & calls")
        vr = ttk.Frame(voice, style="Card.TFrame")
        vr.pack(fill="x")
        self.rec_btn = ttk.Button(vr, text="● Record", style=f"{k}.Accent.TButton", width=14,
                                  command=self.toggle_record, state="disabled")
        self.rec_btn.pack(side="left")
        self.call_btn = ttk.Button(vr, text="Call", width=12, command=self.toggle_call, state="disabled")
        self.call_btn.pack(side="left", padx=(8, 0))
        self.timer = ttk.Label(vr, text="00:00", style="Timer.Card.TLabel")
        self.timer.pack(side="left", padx=(16, 12))
        self.meter = LevelMeter(vr, self.accent)
        self.meter.pack(side="left")
        self.file_btn = ttk.Button(vr, text="Send audio file…", command=self.send_file, state="disabled")
        self.file_btn.pack(side="right")

        ttk.Label(voice, text="Inbox", style="Label.Card.TLabel").pack(anchor="w", pady=(16, 8))
        ir = ttk.Frame(voice, style="Card.TFrame")
        ir.pack(fill="both", expand=True)
        wrap, self.inbox = _listbox(ir, 3)
        wrap.pack(side="left", fill="both", expand=True)
        self.inbox.bind("<Double-Button-1>", lambda e: self.play_selected())
        btns = ttk.Frame(ir, style="Card.TFrame")
        btns.pack(side="left", padx=(12, 0), anchor="n")
        ttk.Button(btns, text="▶ Play", command=self.play_selected).pack(fill="x")
        ttk.Button(btns, text="■ Stop", command=sound.stop_playback).pack(fill="x", pady=(8, 0))

        act = _card(self.root, "Activity", fill="both", expand=True, pady=(0, 16))
        self.log = self._make_log(act, height=3)
        self.log.pack(fill="both", expand=True)
        self.root.protocol("WM_DELETE_WINDOW", self.quit)

    def _role_changed(self):
        role = self.role.get()
        other = "connect" if role == "listen" else "listen"
        if self.port.get() == self.PORTS[other]:
            self.port.set(self.PORTS[role])
        if role == "listen":
            self.host_entry.configure(state="disabled")
            self.host_hint.configure(text="Not used when receiving")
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
            messagebox.showerror("Passphrase", "Enter the shared pairing PIN first "
                                 "(the same one on both laptops).")
            return
        self.logmsg("The PIN stays on this laptop - only an HMAC proof of it is exchanged")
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

    def _on_closed(self, err):
        self.pill.set("Connection failed" if err else "Disconnected", BAD if err else MUTED)
        self._set_chips(None)
        if self.in_call:
            self._end_call()
        if self.rec_start is not None:
            self.recorder.stop()
            self.rec_start = None
            self.rec_btn.configure(text="● Record", style=f"{self.k}.Accent.TButton")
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
            self.call_btn.configure(text="End call", style=f"{self.k}.Danger.TButton")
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
        self.call_btn.configure(text="Call", style="TButton")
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
            self.rec_btn.configure(text="■ Stop & send", style=f"{self.k}.Danger.TButton")
            self.timer.configure(foreground=BAD)
            self._tick()
        else:
            pcm = self.recorder.stop()
            self.rec_start = None
            self.rec_btn.configure(text="● Record", style=f"{self.k}.Accent.TButton")
            self.timer.configure(foreground=C["fg"])
            self.meter.set(0)
            self._send(pcm, sound.SAMPLE_RATE, sound.CHANNELS, sound.SAMPLE_WIDTH)

    def _tick(self):
        if self.rec_start is not None:
            s = int(time.time() - self.rec_start)
            self.timer.configure(text=f"{s // 60:02d}:{s % 60:02d}")
            self.meter.set(self.recorder.level)
            self.root.after(80, self._tick)

    def send_file(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if path:
            pcm, rate, ch, width = sound.load_wav(path)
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
        sound.save_wav(path, m.pcm, m.sample_rate, m.channels, m.sample_width)
        self.received.append(m)
        self.inbox.insert("end", f"  #{m.msg_id:<3} {time.strftime('%H:%M:%S')}   {m.duration:5.1f} s   "
                                 f"from {m.sender}   verified")
        self.inbox.see("end")

    def play_selected(self):
        sel = self.inbox.curselection()
        if sel:
            m = self.received[sel[0]]
            sound.play(m.pcm, m.sample_rate, m.channels)

    def quit(self):
        if self.peer:
            self.peer.close()
        self.root.destroy()


MODE_INFO = {
    "observe": "Passive · forwards everything unchanged and measures the ciphertext (noise)",
    "crack": "Passive · brute-forces the pairing PIN from the handshake, then decrypts the REAL voice · neither side notices",
    "forge": "Active · detects the sender (either direction), drops the real message, and injects a fake you record live · the receiver accepts it as genuine",
}


class RelayApp(_QueuedApp):
    def __init__(self, root: tk.Tk):
        super().__init__(root)
        root.title("CipherCall - Man in the middle")
        k = self.k = _accent_styles(root, "relay")
        self.accent = ACCENTS["relay"]
        self.relay = None
        self._entropy_cache = (0, 0.0)
        self.recorder = sound.Recorder()
        self.udp_player = sound.StreamPlayer()
        self.listening = False
        self.takeover = False
        self.rec_start = None
        self.fake_pcm_recorded = None
        self.fake_rate_recorded = sound.SAMPLE_RATE
        self._alerted = -1
        self._last_frame_count = -1
        self._recovering = False
        self._shown_sig = None
        self._showing_messages = False
        self.pill = _header(root, self.accent, f"Man in the middle · interceptor · this device {local_ip()}")
        self.pill.set("Idle", MUTED)

        cfg = _card(root, "Relay")
        g = ttk.Frame(cfg, style="Card.TFrame")
        g.pack(fill="x")
        self.lport = tk.StringVar(value=str(DEFAULT_PORT))
        self.dhost = tk.StringVar(value="127.0.0.1")
        self.dport = tk.StringVar(value=str(DEFAULT_PORT + 1))
        self.mode = tk.StringVar(value="observe")
        fields = [("Listen port", self.lport, 0, 0, 8), ("Target address", self.dhost, 0, 2, 18),
                  ("Target port", self.dport, 1, 2, 8)]
        for text, var, r, c, w in fields:
            ttk.Label(g, text=text, style="Label.Card.TLabel").grid(row=r, column=c, sticky="w", padx=(0, 12), pady=5)
            ttk.Entry(g, textvariable=var, style=f"{k}.TEntry", width=w).grid(row=r, column=c + 1, sticky="w", padx=(0, 24))
        ttk.Label(g, text="Mode", style="Label.Card.TLabel").grid(row=2, column=0, sticky="w", pady=5)
        seg = ttk.Frame(g, style="Card.TFrame")
        seg.grid(row=2, column=1, columnspan=3, sticky="w", pady=5)
        self.mode_btns = []
        for m in MODES:
            rb = ttk.Radiobutton(seg, text=m, value=m, variable=self.mode, style=f"{k}.Seg.Toolbutton",
                                 command=self._mode_changed)
            rb.pack(side="left")
            self.mode_btns.append(rb)
        self.mode_info = ttk.Label(g, text="", style="Muted.Card.TLabel", wraplength=600)
        self.mode_info.grid(row=3, column=1, columnspan=3, sticky="w")
        fake = ttk.Frame(cfg, style="Card.TFrame")
        fake.pack(fill="x", pady=(10, 0))
        ttk.Label(fake, text="Forged clip (forge)", style="Label.Card.TLabel").pack(side="left", padx=(0, 12))
        self.fake_path = tk.StringVar()
        self.fake_entry = ttk.Entry(fake, textvariable=self.fake_path, style=f"{k}.TEntry")
        self.fake_entry.pack(side="left", fill="x", expand=True)
        self.fake_rec_btn = ttk.Button(fake, text="● Record", width=12, command=self.toggle_fake_record)
        self.fake_rec_btn.pack(side="left", padx=(8, 0))
        self.fake_timer = ttk.Label(fake, text="", style="Muted.Card.TLabel")
        self.fake_timer.pack(side="left", padx=(8, 0))
        self.fake_btn = ttk.Button(fake, text="Browse…", command=self._browse_fake)
        self.fake_btn.pack(side="left", padx=(8, 0))
        self.voice_btn = ttk.Button(fake, text="Forge in sender's voice", command=self.forge_senders_voice)
        self.voice_btn.pack(side="left", padx=(8, 0))
        foot = ttk.Frame(cfg, style="Card.TFrame")
        foot.pack(fill="x", pady=(12, 0))
        self.btn = ttk.Button(foot, text="Start relay", style=f"{k}.Accent.TButton", command=self.start)
        self.btn.pack(side="right")
        self.stop_btn = ttk.Button(foot, text="Stop relay", command=self.stop_relay, state="disabled")
        self.stop_btn.pack(side="right", padx=(0, 8))
        ttk.Label(foot, text="One mode per run - stop the relay to switch mode",
                  style="Muted.Card.TLabel").pack(side="left")
        self._mode_changed()

        tiles = ttk.Frame(root, padding=(16, 0, 16, 12))
        tiles.pack(fill="x")
        self.tiles = {}
        for i, (key, title) in enumerate((("frames", "Frames seen"), ("bytes", "Captured"),
                                          ("entropy", "Entropy"))):
            f, val, note = _tile(tiles, title, self.accent)
            f.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 12, 0))
            tiles.columnconfigure(i, weight=1, uniform="tile")
            self.tiles[key] = (val, note)
        self.tiles["entropy"][1].configure(text="bits per byte · 8.000 = random")

        heard = _card(root, "Captured traffic")
        hr = ttk.Frame(heard, style="Card.TFrame")
        hr.pack(fill="both", expand=True)
        wrap, self.heard = _listbox(hr, 3)
        wrap.pack(side="left", fill="both", expand=True)
        self.heard.bind("<Double-Button-1>", lambda e: self.play_intercepted())
        hb = ttk.Frame(hr, style="Card.TFrame")
        hb.pack(side="left", padx=(12, 0), anchor="n")
        ttk.Button(hb, text="▶ Noise", command=self.play_intercepted).pack(fill="x")
        self.decrypt_btn = ttk.Button(hb, text="▶ Decrypt", command=self.play_recovered, state="disabled")
        self.decrypt_btn.pack(fill="x", pady=(8, 0))
        self.listen_btn = ttk.Button(hb, text="▶ Listen call", command=self.toggle_listen, state="disabled")
        self.listen_btn.pack(fill="x", pady=(8, 0))
        self.takeover_btn = ttk.Button(hb, text="▶ Take over call", command=self.toggle_takeover, state="disabled")
        self.takeover_btn.pack(fill="x", pady=(8, 0))
        ttk.Button(hb, text="■ Stop", command=sound.stop_playback).pack(fill="x", pady=(8, 0))

        act = _card(root, "Activity", fill="both", expand=True, pady=(0, 16))
        self.log = self._make_log(act, height=4)
        self.log.pack(fill="both", expand=True)
        self._refresh()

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
            self.fake_rec_btn.configure(text="■ Stop & inject" if self._live_forge() else "■ Stop")
            self.fake_timer.configure(foreground=BAD)
            self._fake_tick()
        else:
            pcm = self.recorder.stop()
            self.rec_start = None
            self.fake_rec_btn.configure(text="● Record")
            secs = len(pcm) / (sound.SAMPLE_RATE * sound.SAMPLE_WIDTH)
            if self._live_forge():
                r = self.relay
                self.post(self._append, self.log, f"[relay] injecting your {secs:.1f}s fake message now…")
                threading.Thread(target=lambda: r.inject_fake(pcm, sound.SAMPLE_RATE), daemon=True).start()
                self.fake_timer.configure(text=f"{secs:.1f}s injected", foreground=C["muted"])
            else:
                self.fake_pcm_recorded = pcm
                self.fake_rate_recorded = sound.SAMPLE_RATE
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
                          "[relay] ⚠ source detected and intercepted - press ● Record to capture "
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
        sound.play(m.as_pcm())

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
            self.listen_btn.configure(text="■ Stop listening")
            self.post(self._append, self.log, "[relay] listening to the live call (decrypted in real time)…")
        else:
            self._stop_listen()

    def _stop_listen(self):
        self.listening = False
        if self.relay:
            self.relay.on_udp_audio = lambda d, pcm: None
        self.udp_player.stop()
        self.listen_btn.configure(text="▶ Listen call")

    def toggle_takeover(self):
        r = self.relay
        if not r or self.mode.get() != "forge":
            return
        if not self.takeover:
            if not getattr(r, "call_active", False):
                messagebox.showinfo("Take over", "Wait for a live call to start, then take it over.")
                return
            if r.aes_key is None:
                messagebox.showinfo("Take over", "Press ▶ Listen call first so the PIN is cracked, then take over.")
                return
            try:
                if not self.listening:
                    self.udp_player.start()
                    r.on_udp_audio = lambda d, pcm: self.udp_player.feed(pcm, track=d)
                    self.listening = True
                    self.listen_btn.configure(text="■ Stop listening")
                self.recorder.start(on_block=r.inject_call_block)
            except Exception as e:
                messagebox.showerror("Microphone", str(e))
                return
            r.set_call_takeover(True)
            self.takeover = True
            self.takeover_btn.configure(text="■ Stop talking")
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
        self.takeover_btn.configure(text="▶ Take over call")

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
            sound.play(pcm, rate)
        threading.Thread(target=work, daemon=True).start()

    def start(self):
        mode = self.mode.get()
        fake_pcm, fake_rate = None, 16000
        if mode == "forge":
            if self.rec_start is not None:
                messagebox.showerror("Forged clip", "Finish the recording first (press ■ Stop).")
                return
            self._alerted = -1
            path = self.fake_path.get()
            if self.fake_pcm_recorded:
                fake_pcm, fake_rate = self.fake_pcm_recorded, self.fake_rate_recorded
            elif path and not path.startswith("["):
                try:
                    fake_pcm, fake_rate, _, _ = sound.load_wav(path)
                except Exception as e:
                    messagebox.showerror("Forged clip", f"Cannot load that WAV:\n{e}")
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
