"""Launch seed-VC's real-time GUI under Tk 9.x.

Homebrew Python 3.12 links Tk 9.1, which removed the legacy `trace variable`
Tcl subcommand that FreeSimpleGUI still calls via Variable.trace('w', ...).
This shim remaps the old trace API onto Tk 9's trace_add/trace_remove, then
runs real-time-gui.py unchanged. Pass the same flags you'd pass that script,
e.g.  python run_rtgui.py --fp16 True
"""
import os
import runpy
import sys
import tkinter

_MODE = {"w": "write", "r": "read", "u": "unset"}


def _trace(self, mode, callback):
    return self.trace_add(_MODE.get(mode, mode), callback)


def _trace_vdelete(self, mode, cbname):
    try:
        self.trace_remove(_MODE.get(mode, mode), cbname)
    except Exception:
        pass


tkinter.Variable.trace = _trace
tkinter.Variable.trace_variable = _trace
tkinter.Variable.trace_vdelete = _trace_vdelete

_here = os.path.dirname(os.path.abspath(__file__))
os.chdir(_here)
runpy.run_path(os.path.join(_here, "real-time-gui.py"), run_name="__main__")
