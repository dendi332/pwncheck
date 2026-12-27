#!/usr/bin/env python3
"""pwncheck_gui: десктопное окно (tkinter) для pwncheck. Windows / macOS / Linux.

Вся логика берётся из pwncheck.py. Пароль в сеть не уходит:
только первые 5 символов SHA-1 хеша (k-anonymity).
"""
import queue
import threading
import time
import tkinter as tk

import pwncheck as pc

BG, PANEL, LINE, TXT, MUT = "#070d1c", "#0d1630", "#1b2850", "#e6ebff", "#7f8bb0"
RED, ORG, YEL, BLUE, GRN = "#ff4d5e", "#ff9f2e", "#ffd23f", "#3d8bff", "#27d98a"
SCORE_COL = [RED, RED, YEL, GRN, GRN]
F = "Segoe UI"
MONO = "Consolas"


class Btn(tk.Label):
    """Кнопка на Label: одинаково выглядит на Windows и macOS."""
    def __init__(self, master, text, command, primary=False):
        self._bg = BLUE if primary else "#13224d"
        self._hv = "#2a55a8" if primary else "#1a2f66"
        super().__init__(master, text=text, bg=self._bg, fg=TXT, padx=14, pady=8,
                         cursor="hand2", font=(F, 10, "bold" if primary else "normal"))
        self.bind("<Button-1>", lambda e: command())
        self.bind("<Enter>", lambda e: self.config(bg=self._hv))
        self.bind("<Leave>", lambda e: self.config(bg=self._bg))


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("PwnCheck: Password Security Monitor")
        self.configure(bg=BG)
        self.geometry("780x760")
        self.minsize(700, 680)
        self.pwned = None
        self.busy = False
        self.score = -1
        self.q = queue.Queue()
        self._build()
        self.log("grn", "Готово. Пароль обрабатывается только в этом окне")
        self.render()
        self.after(100, self.poll)

    # ---------- UI ----------
    def panel(self, parent, title, expand=False):
        f = tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
        f.pack(fill="both" if expand else "x", expand=expand, pady=(0, 12))
        tk.Label(f, text=title, bg=PANEL, fg=TXT, font=(F, 11, "bold")).pack(anchor="w", padx=14, pady=(10, 6))
        return f

    def textbox(self, parent, height):
        t = tk.Text(parent, height=height, bg="#070c1a", fg=TXT, relief="flat", font=(MONO, 10),
                    wrap="word", state="disabled", highlightthickness=0, padx=8, pady=6)
        t.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        for name, c in [("red", RED), ("org", ORG), ("yel", YEL), ("blue", BLUE), ("grn", GRN), ("mut", MUT)]:
            t.tag_config(name, foreground=c)
        return t

    def _build(self):
        hdr = tk.Frame(self, bg="#09112a")
        hdr.pack(fill="x")
        tk.Label(hdr, text="🛡  PwnCheck", bg="#09112a", fg=TXT, font=(F, 17, "bold")).pack(side="left", padx=(18, 10), pady=12)
        tk.Label(hdr, text="Password Security Monitor", bg="#09112a", fg=MUT, font=(F, 10)).pack(side="left")
        tk.Label(hdr, text="● пароль не покидает компьютер", bg="#09112a", fg=GRN, font=(F, 9)).pack(side="right", padx=18)

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=14)

        # ввод
        p = self.panel(body, "Password Analyzer")
        self.var = tk.StringVar()
        self.var.trace_add("write", lambda *a: self.on_change())
        self.entry = tk.Entry(p, textvariable=self.var, show="•", bg="#0a1226", fg=TXT, insertbackground=TXT,
                              relief="flat", font=(MONO, 14), highlightthickness=1,
                              highlightbackground=LINE, highlightcolor=BLUE)
        self.entry.pack(fill="x", padx=14, ipady=8)
        self.entry.bind("<Return>", lambda e: self.check())
        self.entry.focus_set()
        row = tk.Frame(p, bg=PANEL)
        row.pack(fill="x", padx=14, pady=10)
        self.eye = Btn(row, "Показать", self.toggle)
        self.eye.pack(side="left", padx=(0, 8))
        Btn(row, "Проверить утечки", self.check, primary=True).pack(side="left", padx=(0, 8))
        Btn(row, "Сгенерировать", self.generate).pack(side="left", padx=(0, 8))
        Btn(row, "Копировать", self.copy).pack(side="left")

        # KPI
        kp = tk.Frame(body, bg=BG)
        kp.pack(fill="x", pady=(0, 12))
        self.kpi = {}
        for i, (key, title) in enumerate([("len", "Длина"), ("ent", "Энтропия"), ("time", "Время подбора"), ("leak", "Утечки (HIBP)")]):
            kp.columnconfigure(i, weight=1, uniform="k")
            c = tk.Frame(kp, bg=PANEL, highlightbackground=LINE, highlightthickness=1)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0))
            tk.Label(c, text=title, bg=PANEL, fg=MUT, font=(F, 9)).pack(anchor="w", padx=12, pady=(10, 0))
            v = tk.Label(c, text="-", bg=PANEL, fg=TXT, font=(F, 14, "bold"))
            v.pack(anchor="w", padx=12, pady=(0, 10))
            self.kpi[key] = v

        # стойкость
        s = self.panel(body, "Strength")
        self.bar = tk.Canvas(s, height=16, bg=PANEL, highlightthickness=0)
        self.bar.pack(fill="x", padx=14)
        self.bar.bind("<Configure>", lambda e: self.draw_bar())
        self.slabel = tk.Label(s, text="-", bg=PANEL, fg=MUT, font=(F, 12, "bold"))
        self.slabel.pack(anchor="w", padx=14, pady=(6, 10))

        # findings и сеть
        f = self.panel(body, "Findings")
        self.find = self.textbox(f, 6)
        n = self.panel(body, "Network Inspector: что ушло в сеть", expand=True)
        self.net = self.textbox(n, 6)

    def draw_bar(self):
        c = self.bar
        c.delete("all")
        w = max(c.winfo_width(), 100)
        gap = 6
        seg = (w - gap * 4) / 5
        for i in range(5):
            col = SCORE_COL[self.score] if i <= self.score else LINE
            c.create_rectangle(i * (seg + gap), 2, i * (seg + gap) + seg, 14, fill=col, outline="")

    def put(self, t, text, tag=None):
        t.config(state="normal")
        t.insert("end", text + "\n", tag)
        t.see("end")
        t.config(state="disabled")

    def log(self, tag, text):
        self.put(self.net, time.strftime("%H:%M:%S") + "  " + text, tag)

    # ---------- логика ----------
    def on_change(self):
        self.pwned = None
        self.render()

    def render(self):
        pw = self.var.get()
        self.find.config(state="normal")
        self.find.delete("1.0", "end")
        self.find.config(state="disabled")
        if not pw:
            for k in ("ent", "time"):
                self.kpi[k].config(text="-", fg=TXT)
            self.kpi["len"].config(text="0")
            self.kpi["leak"].config(text="не проверено", fg=MUT)
            self.slabel.config(text="-", fg=MUT)
            self.score = -1
            self.draw_bar()
            return
        a = pc.analyze(pw)
        self.score = a.score
        self.kpi["len"].config(text=str(len(pw)))
        self.kpi["ent"].config(text=f"~{a.entropy:.0f} бит")
        self.kpi["time"].config(text=a.crack_time)
        self.slabel.config(text=a.label, fg=SCORE_COL[a.score])
        self.draw_bar()
        if self.busy:
            self.kpi["leak"].config(text="проверяю…", fg=MUT)
        elif self.pwned is None:
            self.kpi["leak"].config(text="не проверено", fg=MUT)
        elif self.pwned:
            n = f"{self.pwned:,}".replace(",", " ")
            self.kpi["leak"].config(text=f"{n} раз", fg=RED)
            self.put(self.find, f"● Critical   Найден в утечках {n} раз: не используйте", "red")
        else:
            self.kpi["leak"].config(text="не найден", fg=GRN)
            self.put(self.find, "● Info       В известных утечках не найден", "grn")
        for tip in a.tips:
            self.put(self.find, "● Warning    " + tip, "yel")
        if not a.tips and self.pwned is None:
            self.put(self.find, "● Info       Проблем в оценке стойкости не найдено", "mut")

    def toggle(self):
        hidden = self.entry.cget("show") != ""
        self.entry.config(show="" if hidden else "•")
        self.eye.config(text="Скрыть" if hidden else "Показать")

    def generate(self):
        self.var.set(pc.generate(20))
        self.entry.config(show="")
        self.eye.config(text="Скрыть")
        self.log("grn", "Пароль сгенерирован локально (secrets)")

    def copy(self):
        pw = self.var.get()
        if not pw:
            return
        self.clipboard_clear()
        self.clipboard_append(pw)
        self.log("grn", "Скопировано. Буфер обмена очистится через 30 секунд")
        self.after(30000, self._clear_clip, pw)

    def _clear_clip(self, pw):
        try:
            if self.clipboard_get() == pw:
                self.clipboard_clear()
                self.log("mut", "Буфер обмена очищен")
        except tk.TclError:
            pass

    def check(self):
        pw = self.var.get()
        if not pw or self.busy:
            return
        self.busy = True
        self.render()
        threading.Thread(target=self.worker, args=(pw,), daemon=True).start()

    def worker(self, pw):
        try:
            digest = pc.sha1_hex(pw)
            prefix, suffix = digest[:5], digest[5:]
            self.q.put(("log", "grn", "SHA-1 вычислен локально, суффикс остаётся на компьютере"))
            self.q.put(("log", "org", f"→ GET /range/{prefix}   (отправлено 5 символов хеша)"))
            text = pc.http_fetch(prefix)
            self.q.put(("log", "blue", f"← получено записей: {len(text.splitlines())} (включая padding)"))
            cnt = pc.parse_range_response(text, suffix)
            self.q.put(("log", "grn", "Сравнение выполнено локально: " + ("НАЙДЕН" if cnt else "не найден")))
            self.q.put(("done", pw, cnt, None))
        except pc.PwnedAPIError as e:
            self.q.put(("done", pw, None, str(e)))

    def poll(self):
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    self.log(*rest)
                else:
                    self.finish(*rest)
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def finish(self, pw, cnt, err):
        self.busy = False
        if err:
            self.log("org", "Ошибка: " + err)
            self.render()
            self.kpi["leak"].config(text="ошибка сети", fg=ORG)
            return
        if pw != self.var.get():  # пароль изменили, пока шёл запрос
            self.render()
            return
        self.pwned = cnt
        self.render()


if __name__ == "__main__":
    App().mainloop()
