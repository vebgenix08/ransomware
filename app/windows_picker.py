"""One-shot Windows picker. The path comes from this dialog, never from HTTP."""
import json
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk


def pick(title, directory):
    window = tk.Tk()
    window.title(title)
    window.attributes("-topmost", True)
    window.resizable(True, False)
    width, height = 650, 222
    window.geometry(f"{width}x{height}+{(window.winfo_screenwidth()-width)//2}+{(window.winfo_screenheight()-height)//2}")
    panel = ttk.Frame(window, padding=20)
    panel.pack(fill="both", expand=True)
    ttk.Label(panel, text=title, font=("Segoe UI", 12, "bold")).pack(anchor="w")
    ttk.Label(panel, text="Browse for a folder or paste its full path. Only select a folder you trust.").pack(anchor="w", pady=6)
    row = ttk.Frame(panel)
    row.pack(fill="x", pady=6)
    path = tk.StringVar()
    field = ttk.Entry(row, textvariable=path, font=("Segoe UI", 10))
    field.pack(side="left", fill="x", expand=True, ipady=4)
    message = ttk.Label(panel, text="", foreground="#9c271b")
    message.pack(anchor="w")
    chosen = ""

    def browse():
        result = filedialog.askdirectory(parent=window, title="Select folder", mustexist=True,
                                         initialdir=directory)
        if result:
            path.set(str(Path(result)))
            message.configure(text="")

    def select(event=None):
        nonlocal chosen
        raw = path.get().strip().strip('"')
        candidate = Path(raw)
        if (not candidate.is_absolute() or raw.startswith(("\\\\", "//"))
                or not candidate.is_dir()):
            message.configure(text="Enter the full path of an existing local folder.")
            return
        chosen = str(candidate)
        window.destroy()

    ttk.Button(row, text="Browse...", command=browse).pack(side="right", padx=(10, 0))
    controls = ttk.Frame(panel)
    controls.pack(fill="x", pady=6)
    ttk.Button(controls, text="Select folder", command=select).pack(side="right")
    ttk.Button(controls, text="Cancel", command=window.destroy).pack(side="right", padx=10)
    window.bind("<Return>", select)
    window.bind("<Escape>", lambda event: window.destroy())
    window.after(100, field.focus_force)
    window.mainloop()
    return chosen


if __name__ == "__main__":
    print(json.dumps(pick(sys.argv[1], sys.argv[2])))
