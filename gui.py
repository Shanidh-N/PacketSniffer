import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import datetime
import os
import sys

from sniffer_core import PacketSniffer, SCAPY_AVAILABLE, LOG_FILE, PACKET_LOG_FILE

BG        = "#0a0e1a"
BG2       = "#0f1629"
BG3       = "#162040"
ACCENT    = "#00d4ff"
ACCENT2   = "#00ff9d"
ACCENT3   = "#ff6b35"
HTTP_CLR  = "#ffd93d"
TCP_CLR   = "#00d4ff"
UDP_CLR   = "#a855f7"
ICMP_CLR  = "#fb923c"
TEXT      = "#e2e8f0"
TEXT_DIM  = "#64748b"
BORDER    = "#1e3a5f"
RED       = "#ff4757"
GREEN     = "#00ff9d"


class PacketSnifferApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("⚡ Packet Sniffer & Traffic Logger")
        self.geometry("1280x800")
        self.minsize(1000, 650)
        self.configure(bg=BG)
        self.resizable(True, True)

        self.sniffer = PacketSniffer(callback=self._on_packet)
        self.packet_rows = []
        self.auto_scroll = tk.BooleanVar(value=True)
        self.filter_proto = tk.StringVar(value="ALL")
        self._row_colors = {
            "TCP":  TCP_CLR,
            "UDP":  UDP_CLR,
            "ICMP": ICMP_CLR,
            "HTTP": HTTP_CLR,
        }

        self._build_ui()
        self._refresh_interfaces()
        self.protocol("WM_DELETE_WINDOW", self._on_close)


    def _build_ui(self):
        self._build_header()
        self._build_toolbar()
        self._build_body()
        self._build_statusbar()

    def _build_header(self):
        hdr = tk.Frame(self, bg=BG2, height=64)
        hdr.pack(fill="x", side="top")
        hdr.pack_propagate(False)

        self.status_dot = tk.Label(hdr, text="●", font=("Courier", 14),
                                   fg=TEXT_DIM, bg=BG2)
        self.status_dot.pack(side="left", padx=(20, 6), pady=16)

        title = tk.Label(hdr,
                         text="PACKET SNIFFER & TRAFFIC LOGGER",
                         font=("Courier", 16, "bold"),
                         fg=ACCENT, bg=BG2)
        title.pack(side="left", pady=16)

        sub = tk.Label(hdr, text="  //  Network Forensics Tool",
                       font=("Courier", 10), fg=TEXT_DIM, bg=BG2)
        sub.pack(side="left", pady=16)

        if not SCAPY_AVAILABLE:
            demo_lbl = tk.Label(hdr, text="[ DEMO MODE — install scapy for live capture ]",
                                font=("Courier", 9), fg=ACCENT3, bg=BG2)
            demo_lbl.pack(side="right", padx=20)

        self.stat_frame = tk.Frame(hdr, bg=BG2)
        self.stat_frame.pack(side="right", padx=20)
        self._stat_labels = {}
        for label, color in [("TOTAL", TEXT), ("TCP", TCP_CLR),
                              ("UDP", UDP_CLR), ("HTTP", HTTP_CLR), ("ICMP", ICMP_CLR)]:
            f = tk.Frame(self.stat_frame, bg=BG3, padx=10, pady=4)
            f.pack(side="left", padx=3)
            tk.Label(f, text=label, font=("Courier", 7), fg=TEXT_DIM, bg=BG3).pack()
            v = tk.Label(f, text="0", font=("Courier", 14, "bold"), fg=color, bg=BG3)
            v.pack()
            self._stat_labels[label] = v

    def _build_toolbar(self):
        bar = tk.Frame(self, bg=BG3, height=48)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        tk.Label(bar, text="INTERFACE:", font=("Courier", 9),
                 fg=TEXT_DIM, bg=BG3).pack(side="left", padx=(16, 4), pady=12)
        self.iface_var = tk.StringVar(value="default")
        self.iface_combo = ttk.Combobox(bar, textvariable=self.iface_var,
                                        width=18, font=("Courier", 9))
        self._style_combo()
        self.iface_combo.pack(side="left", pady=12)

        tk.Label(bar, text="  FILTER:", font=("Courier", 9),
                 fg=TEXT_DIM, bg=BG3).pack(side="left", padx=(12, 4))
        self.filter_entry = tk.Entry(bar, font=("Courier", 9),
                                     bg=BG2, fg=ACCENT, insertbackground=ACCENT,
                                     relief="flat", width=20,
                                     highlightthickness=1, highlightcolor=ACCENT,
                                     highlightbackground=BORDER)
        self.filter_entry.pack(side="left", pady=12, ipady=3)
        self.filter_entry.insert(0, "tcp or udp or icmp")

        tk.Label(bar, text="  SHOW:", font=("Courier", 9),
                 fg=TEXT_DIM, bg=BG3).pack(side="left", padx=(16, 6))
        for proto in ["ALL", "TCP", "UDP", "HTTP", "ICMP"]:
            color = self._row_colors.get(proto, TEXT)
            b = tk.Button(bar, text=proto, font=("Courier", 8, "bold"),
                          fg=color, bg=BG2, relief="flat", padx=8, pady=3,
                          cursor="hand2", activebackground=BG3, activeforeground=color,
                          command=lambda p=proto: self._set_proto_filter(p))
            b.pack(side="left", padx=2)

        self.clear_btn = tk.Button(bar, text="⊘ CLEAR", font=("Courier", 9, "bold"),
                                   fg=TEXT_DIM, bg=BG2, relief="flat", padx=10, pady=3,
                                   cursor="hand2", command=self._clear_packets)
        self.clear_btn.pack(side="right", padx=6, pady=10)

        self.export_btn = tk.Button(bar, text="↓ EXPORT LOG", font=("Courier", 9, "bold"),
                                    fg=ACCENT2, bg=BG2, relief="flat", padx=10, pady=3,
                                    cursor="hand2", command=self._export_log)
        self.export_btn.pack(side="right", padx=6, pady=10)

        self.stop_btn = tk.Button(bar, text="■ STOP", font=("Courier", 9, "bold"),
                                  fg=RED, bg=BG2, relief="flat", padx=14, pady=3,
                                  cursor="hand2", command=self._stop_sniff,
                                  state="disabled")
        self.stop_btn.pack(side="right", padx=6, pady=10)

        self.start_btn = tk.Button(bar, text="▶ START CAPTURE", font=("Courier", 9, "bold"),
                                   fg=GREEN, bg=BG2, relief="flat", padx=14, pady=3,
                                   cursor="hand2", command=self._start_sniff)
        self.start_btn.pack(side="right", padx=6, pady=10)

    def _build_body(self):
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(8, 0))

        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True)

        cols_frame = tk.Frame(left, bg=BG3)
        cols_frame.pack(fill="x")
        headers = [("#", 5), ("TIME", 10), ("PROTO", 6), ("SRC IP", 18),
                   ("DST IP", 18), ("SPORT", 7), ("DPORT", 7), ("SIZE", 7), ("INFO", 30)]
        for name, w in headers:
            tk.Label(cols_frame, text=name, font=("Courier", 8, "bold"),
                     fg=ACCENT, bg=BG3, width=w, anchor="w",
                     padx=4).pack(side="left")

        list_frame = tk.Frame(left, bg=BG)
        list_frame.pack(fill="both", expand=True)

        self.packet_list = tk.Listbox(
            list_frame,
            font=("Courier", 9),
            bg=BG, fg=TEXT,
            selectbackground=BG3,
            selectforeground=ACCENT,
            relief="flat",
            highlightthickness=0,
            borderwidth=0,
            activestyle="none"
        )
        scrollbar_y = tk.Scrollbar(list_frame, orient="vertical",
                                   command=self.packet_list.yview)
        scrollbar_x = tk.Scrollbar(list_frame, orient="horizontal",
                                   command=self.packet_list.xview)
        self.packet_list.configure(yscrollcommand=scrollbar_y.set,
                                   xscrollcommand=scrollbar_x.set)
        scrollbar_y.pack(side="right", fill="y")
        scrollbar_x.pack(side="bottom", fill="x")
        self.packet_list.pack(side="left", fill="both", expand=True)
        self.packet_list.bind("<<ListboxSelect>>", self._on_select_packet)

        right = tk.Frame(body, bg=BG, width=380)
        right.pack(side="right", fill="y", padx=(10, 0))
        right.pack_propagate(False)

        tk.Label(right, text="▸ PACKET DETAIL", font=("Courier", 9, "bold"),
                 fg=ACCENT, bg=BG).pack(anchor="w", pady=(0, 4))
        self.detail_box = scrolledtext.ScrolledText(
            right, height=14, font=("Courier", 9),
            bg=BG2, fg=ACCENT2, relief="flat",
            highlightthickness=1, highlightbackground=BORDER,
            insertbackground=ACCENT, wrap="word", state="disabled"
        )
        self.detail_box.pack(fill="x")

        tk.Label(right, text="▸ HTTP TRAFFIC LOG", font=("Courier", 9, "bold"),
                 fg=HTTP_CLR, bg=BG).pack(anchor="w", pady=(12, 4))
        self.http_box = scrolledtext.ScrolledText(
            right, height=18, font=("Courier", 9),
            bg=BG2, fg=HTTP_CLR, relief="flat",
            highlightthickness=1, highlightbackground=BORDER,
            insertbackground=HTTP_CLR, wrap="word", state="disabled"
        )
        self.http_box.pack(fill="both", expand=True)

        tk.Checkbutton(right, text="Auto-scroll", variable=self.auto_scroll,
                       font=("Courier", 8), fg=TEXT_DIM, bg=BG,
                       selectcolor=BG3, activebackground=BG,
                       activeforeground=TEXT).pack(anchor="e", pady=4)

    def _build_statusbar(self):
        status = tk.Frame(self, bg=BG3, height=26)
        status.pack(fill="x", side="bottom")
        status.pack_propagate(False)

        self.status_var = tk.StringVar(value="Ready. Press START CAPTURE to begin.")
        tk.Label(status, textvariable=self.status_var,
                 font=("Courier", 8), fg=TEXT_DIM, bg=BG3,
                 anchor="w").pack(side="left", padx=10)

        self.log_path_lbl = tk.Label(status,
                                     text=f"HTTP Log: {os.path.abspath(LOG_FILE)}",
                                     font=("Courier", 8), fg=TEXT_DIM, bg=BG3)
        self.log_path_lbl.pack(side="right", padx=10)


    def _style_combo(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TCombobox",
                        fieldbackground=BG2, background=BG3,
                        foreground=ACCENT, selectbackground=BG3,
                        selectforeground=ACCENT, arrowcolor=ACCENT)


    def _refresh_interfaces(self):
        ifaces = self.sniffer.get_interfaces()
        self.iface_combo["values"] = ["default"] + ifaces
        self.iface_var.set("default")

    def _start_sniff(self):
        iface = self.iface_var.get()
        if iface == "default":
            iface = None
        bpf = self.filter_entry.get().strip()
        self.sniffer.start(interface=iface, filter_str=bpf)
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status_var.set("⚡ Capturing packets... (run as root for full capture)")
        self.status_dot.config(fg=GREEN)
        self._blink_dot()

    def _stop_sniff(self):
        self.sniffer.stop()
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_var.set(f"■ Capture stopped. {self.sniffer.packet_count} packets captured.")
        self.status_dot.config(fg=RED)

    def _clear_packets(self):
        self.packet_list.delete(0, "end")
        self.packet_rows.clear()
        self._write_detail("")
        self._clear_http_display()
        self.status_var.set("Cleared.")

    def _set_proto_filter(self, proto):
        self.filter_proto.set(proto)
        self.status_var.set(f"Filter: {proto}")

    def _export_log(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt")],
            initialfile="http_traffic_export.log"
        )
        if path:
            try:
                import shutil
                shutil.copy(LOG_FILE, path)
                messagebox.showinfo("Export", f"HTTP log exported to:\n{path}")
            except Exception as e:
                messagebox.showerror("Export Error", str(e))

    def _blink_dot(self, state=True):
        if not self.sniffer.running:
            return
        color = GREEN if state else BG3
        self.status_dot.config(fg=color)
        self.after(600, self._blink_dot, not state)

    def _on_packet(self, info):
        self.after(0, self._update_ui, info)

    def _update_ui(self, info):
        if info.get("type") == "error":
            self.status_var.set(f"⚠ {info['message']}")
            return

        stats = info.get("stats", {})
        self._stat_labels["TOTAL"].config(text=str(stats.get("total", 0)))
        self._stat_labels["TCP"].config(text=str(stats.get("tcp", 0)))
        self._stat_labels["UDP"].config(text=str(stats.get("udp", 0)))
        self._stat_labels["HTTP"].config(text=str(stats.get("http", 0)))
        self._stat_labels["ICMP"].config(text=str(stats.get("icmp", 0)))

        proto = info.get("proto", "")
        is_http = info.get("type") == "http"

        if proto not in ("TCP", "UDP", "ICMP") and not is_http:
            return

        cur_filter = self.filter_proto.get()
        if cur_filter != "ALL":
            if cur_filter == "HTTP" and not is_http:
                return
            elif cur_filter != "HTTP" and proto != cur_filter:
                return

        disp_proto = "HTTP" if is_http else proto
        color = self._row_colors.get(disp_proto, TEXT)
        http_info = info.get("http", "") or ""
        host = info.get("host", "") or ""
        info_str = f"{http_info[:28]}" if http_info else f"{'→ ' + host if host else ''}"

        row = (
            f"  {info['id']:>5}  "
            f"{info['timestamp']:>12}  "
            f"{disp_proto:<6}  "
            f"{info['src']:<20}"
            f"{info['dst']:<20}"
            f"{str(info['sport']):<8}"
            f"{str(info['dport']):<8}"
            f"{str(info['size']):<8}"
            f"{info_str}"
        )

        self.packet_list.insert("end", row)
        self.packet_list.itemconfig("end", foreground=color)
        self.packet_rows.append(info)

        if self.auto_scroll.get():
            self.packet_list.yview_moveto(1.0)

        if is_http:
            self._add_http_entry(info)

    def _on_select_packet(self, event):
        sel = self.packet_list.curselection()
        if not sel:
            return
        idx = sel[0]
        if idx >= len(self.packet_rows):
            return
        info = self.packet_rows[idx]
        self._show_detail(info)

    def _show_detail(self, info):
        proto = info.get("proto", "?")
        is_http = info.get("type") == "http"
        lines = [
            "╔══════════════════════════════════════╗",
            f"║  PACKET #{info.get('id', '?'):>5}  @  {info.get('timestamp','')}  ║",
            "╠══════════════════════════════════════╣",
            f"  Protocol  : {'HTTP (TCP)' if is_http else proto}",
            f"  Source     : {info.get('src', '?')}:{info.get('sport', '?')}",
            f"  Destination: {info.get('dst', '?')}:{info.get('dport', '?')}",
            f"  Size       : {info.get('size', '?')} bytes",
            "──────────────────────────────────────",
        ]
        if proto == "TCP" or is_http:
            lines += [
                "  TCP HEADER",
                f"  Src Port : {info.get('sport', '?')}",
                f"  Dst Port : {info.get('dport', '?')}",
            ]
        elif proto == "UDP":
            lines += [
                "  UDP HEADER",
                f"  Src Port : {info.get('sport', '?')}",
                f"  Dst Port : {info.get('dport', '?')}",
            ]
        elif proto == "ICMP":
            lines += ["  ICMP PACKET (ping/traceroute)"]

        if is_http:
            lines += [
                "──────────────────────────────────────",
                "  HTTP REQUEST",
                f"  Method/URL : {info.get('http', '?')}",
                f"  Host       : {info.get('host', 'N/A')}",
            ]
        lines.append("╚══════════════════════════════════════╝")
        self._write_detail("\n".join(lines))

    def _write_detail(self, text):
        self.detail_box.config(state="normal")
        self.detail_box.delete("1.0", "end")
        self.detail_box.insert("end", text)
        self.detail_box.config(state="disabled")

    def _add_http_entry(self, info):
        self.http_box.config(state="normal")
        ts = info.get("timestamp", "")
        self.http_box.insert("end",
            f"[{ts}]\n"
            f"  {info.get('http','')}\n"
            f"  Host : {info.get('host','?')}\n"
            f"  From : {info.get('src','?')}\n"
            f"  {'─'*34}\n"
        )
        self.http_box.config(state="disabled")
        if self.auto_scroll.get():
            self.http_box.yview_moveto(1.0)

    def _clear_http_display(self):
        self.http_box.config(state="normal")
        self.http_box.delete("1.0", "end")
        self.http_box.config(state="disabled")

    def _on_close(self):
        self.sniffer.stop()
        self.destroy()


if __name__ == "__main__":
    app = PacketSnifferApp()
    app.mainloop()