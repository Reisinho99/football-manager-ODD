"""Standalone graphical TCM24 diagnostic, no FMODD game interaction or writes."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# Works from source and in a PyInstaller one-file executable.
if getattr(sys, "frozen", False):
    from club_logo_index import index_club_logos
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from tools.club_logo_index import index_club_logos


def default_graphics() -> Path:
    return Path.home() / "Documents" / "Sports Interactive" / "Football Manager 2024" / "graphics"


def main() -> None:
    root = tk.Tk()
    root.title("FMODD TCM24 - Verificador de emblemas")
    root.geometry("690x385")
    root.minsize(630, 350)
    tk.Label(root, text="TCM24 - Diagnostico de emblemas (FM24)", font=("Segoe UI", 14, "bold")).pack(pady=(15, 5))
    tk.Label(root, text="Ferramenta de leitura: nao altera o FM24, FMODD ou os emblemas.").pack()
    frame = ttk.Frame(root, padding=12)
    frame.pack(fill="x")
    folder = tk.StringVar(value=str(default_graphics()))
    ttk.Label(frame, text="Pasta graphics:").pack(anchor="w")
    line = ttk.Frame(frame)
    line.pack(fill="x", pady=(5, 9))
    ttk.Entry(line, textvariable=folder).pack(side="left", fill="x", expand=True)
    ttk.Button(line, text="Escolher...", command=lambda: choose()).pack(side="left", padx=(7, 0))

    status = tk.StringVar(value="Selecione a pasta e clique em Analisar.")
    ttk.Label(frame, textvariable=status, wraplength=650).pack(anchor="w", pady=6)
    lookup_frame = ttk.Frame(frame)
    lookup_frame.pack(fill="x", pady=12)
    ttk.Label(lookup_frame, text="ID nativo de clube (opcional):").pack(side="left")
    uid = tk.StringVar()
    entry = ttk.Entry(lookup_frame, width=17, textvariable=uid)
    entry.pack(side="left", padx=8)
    result = tk.StringVar(value="")
    ttk.Label(frame, textvariable=result, wraplength=645).pack(anchor="w")
    current = [None]
    busy = [False]

    def choose() -> None:
        selected = filedialog.askdirectory(initialdir=folder.get() if Path(folder.get()).is_dir() else str(Path.home()))
        if selected:
            folder.set(selected)

    def verify() -> None:
        if current[0] is None:
            result.set("Analise primeiro uma pasta.")
            return
        text = uid.get().strip()
        match = current[0].resolve(text)
        result.set(f"Emblema encontrado: {match}" if match else "ID sem emblema valido ou correspondencia ambigua.")

    def scan() -> None:
        if busy[0]:
            return
        target = Path(folder.get()).expanduser()
        if not target.is_dir():
            messagebox.showwarning("Pasta inexistente", "Escolha uma pasta graphics que exista no computador.")
            return
        busy[0] = True
        status.set("A analisar config.xml nas subpastas...")

        def worker() -> None:
            try:
                index = index_club_logos(target)
                message = (f"Analise concluida: {index.config_files} config.xml; "
                           f"{len(index.logos)} emblemas validos; "
                           f"{len(index.conflicts)} IDs contraditorios; "
                           f"{index.rejected_records} registos rejeitados.")
            except Exception as exc:
                index = None
                message = f"Erro de leitura: {type(exc).__name__}: {exc}"

            def finish() -> None:
                current[0] = index
                status.set(message)
                busy[0] = False
                result.set("")
            root.after(0, finish)
        threading.Thread(target=worker, daemon=True).start()

    actions = ttk.Frame(frame)
    actions.pack(fill="x", pady=8)
    ttk.Button(actions, text="Analisar TCM24", command=scan).pack(side="left")
    ttk.Button(actions, text="Procurar ID", command=verify).pack(side="left", padx=8)
    tk.Label(root, text="Nota: este verificador NAO e o FMODD modificado. E apenas um diagnostico do pack.", fg="#555").pack(side="bottom", pady=12)
    root.mainloop()


if __name__ == "__main__":
    main()
