#!/usr/bin/env python3
"""
Generador de gráficos para los benchmarks del Hito 5.

Lee benchmarks/concurrency.csv y benchmarks/bufsize.csv y produce:
  1. benchmarks/throughput_vs_concurrency.{png|svg}
  2. benchmarks/latency_rss_vs_concurrency.{png|svg}
  3. benchmarks/throughput_vs_bufsize.{png|svg}

Si matplotlib está disponible, genera PNG en alta resolución (180 DPI).
Si no está instalado, genera gráficos SVG vectoriales limpios usando solo
la librería estándar de Python.
"""

import csv
import math
import os
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH_DIR = os.path.join(REPO_ROOT, "benchmarks")
CONC_CSV = os.path.join(BENCH_DIR, "concurrency.csv")
BUF_CSV = os.path.join(BENCH_DIR, "bufsize.csv")

# Paleta sobria, legible e imprimible (colorblind-friendly)
C_BLUE = "#1f6feb"
C_ORANGE = "#d97706"
C_GREEN = "#15803d"
C_RED = "#dc2626"
C_PURPLE = "#7c3aed"
C_GRID = "#e5e7eb"
C_AXIS = "#374151"
C_TEXT = "#111827"
C_MUTED = "#6b7280"

FONT_FAMILY = "DejaVu Sans, Noto Sans, Liberation Sans, Arial, Helvetica, sans-serif"


def load_csv(path: str) -> List[Dict[str, str]]:
    if not os.path.exists(path):
        print(f"ERROR: No se encontró {path}. Ejecutá primero tests/test_hito5_stress.py.", file=sys.stderr)
        sys.exit(1)
    with open(path, "r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def fmt_bufsize(b: int) -> str:
    return f"{b // 1024} KiB" if b >= 1024 else f"{b} B"


def nice_ceil(val: float) -> float:
    if val <= 0:
        return 1.0
    exp = math.floor(math.log10(val))
    base = 10.0 ** exp
    frac = val / base
    for step in (1.0, 1.2, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0):
        if frac <= step:
            return step * base
    return 10.0 * base


# ============================================================================
# Backend Matplotlib (PNG 180 DPI si está instalado)
# ============================================================================

def generate_with_matplotlib(conc: List[Dict[str, str]], buf: List[Dict[str, str]]) -> List[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    outputs: List[str] = []
    xs_labels = [row["concurrency"] for row in conc]
    xs = list(range(len(xs_labels)))
    agg_tp = [float(row["agg_throughput_mibs"]) for row in conc]
    cli_tp = [float(row["per_client_throughput_mibs"]) for row in conc]
    p50 = [float(row["lat_p50_ms"]) for row in conc]
    p95 = [float(row["lat_p95_ms"]) for row in conc]
    p99 = [float(row["lat_p99_ms"]) for row in conc]
    rss = [float(row["peak_rss_mib"]) for row in conc]
    fds = [int(row["peak_fds"]) for row in conc]

    # 1. throughput_vs_concurrency.png
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0), dpi=180)
    fig.suptitle("socks5d — Throughput vs. Concurrencia", fontsize=13, fontweight="bold")

    ax1.plot(xs, agg_tp, marker="o", color=C_BLUE, linewidth=2.2, label="Agregado (MiB/s)")
    ax1.set_title("Throughput agregado")
    ax1.set_xlabel("Clientes concurrentes")
    ax1.set_ylabel("Throughput (MiB/s)")
    ax1.set_xticks(xs, xs_labels)
    ax1.grid(True, linestyle="--", alpha=0.5)
    for x, y in zip(xs, agg_tp):
        ax1.annotate(f"{y:.0f}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8)

    ax2.plot(xs, cli_tp, marker="s", color=C_ORANGE, linewidth=2.2, label="Por cliente (MiB/s)")
    ax2.set_yscale("log")
    ax2.set_title("Throughput promedio por cliente (escala log)")
    ax2.set_xlabel("Clientes concurrentes")
    ax2.set_ylabel("Throughput por cliente (MiB/s)")
    ax2.set_xticks(xs, xs_labels)
    ax2.grid(True, which="both", linestyle="--", alpha=0.45)
    for x, y in zip(xs, cli_tp):
        ax2.annotate(f"{y:.2f}" if y < 10 else f"{y:.0f}", (x, y), textcoords="offset points", xytext=(0, 7), ha="center", fontsize=8)

    fig.tight_layout()
    out1 = os.path.join(BENCH_DIR, "throughput_vs_concurrency.png")
    fig.savefig(out1, dpi=180)
    plt.close(fig)
    outputs.append(out1)

    # 2. latency_rss_vs_concurrency.png
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0), dpi=180)
    fig.suptitle("socks5d — Latencia y Memoria RSS vs. Concurrencia", fontsize=13, fontweight="bold")

    ax1.plot(xs, p50, marker="o", color=C_GREEN, linewidth=2.0, label="p50")
    ax1.plot(xs, p95, marker="s", color=C_ORANGE, linewidth=2.0, label="p95")
    ax1.plot(xs, p99, marker="^", color=C_RED, linewidth=2.0, label="p99")
    ax1.set_title("Latencia de conexión + primer byte")
    ax1.set_xlabel("Clientes concurrentes")
    ax1.set_ylabel("Latencia (ms)")
    ax1.set_xticks(xs, xs_labels)
    ax1.grid(True, linestyle="--", alpha=0.5)
    ax1.legend()

    ax2.plot(xs, rss, marker="o", color=C_PURPLE, linewidth=2.2, label="RSS pico (MiB)")
    ax2.set_title("Memoria RSS pico y FDs observados")
    ax2.set_xlabel("Clientes concurrentes")
    ax2.set_ylabel("RSS pico (MiB)")
    ax2.set_xticks(xs, xs_labels)
    ax2.grid(True, linestyle="--", alpha=0.5)
    for x, y, fd in zip(xs, rss, fds):
        tag = f"{y:.1f} MiB\n({fd} FDs)"
        color = C_RED if fd > 1024 else C_AXIS
        ax2.annotate(tag, (x, y), textcoords="offset points", xytext=(0, 8), ha="center", fontsize=7.5, color=color)

    fig.tight_layout()
    out2 = os.path.join(BENCH_DIR, "latency_rss_vs_concurrency.png")
    fig.savefig(out2, dpi=180)
    plt.close(fig)
    outputs.append(out2)

    # 3. throughput_vs_bufsize.png
    sizes = sorted({int(r["bufsize_bytes"]) for r in buf})
    size_labels = [fmt_bufsize(s) for s in sizes]
    by_key = {(r["workload"], int(r["bufsize_bytes"])): r for r in buf}
    s_tp = [float(by_key[("single_64m", s)]["agg_throughput_mibs"]) for s in sizes]
    c_tp = [float(by_key[("conc_100", s)]["agg_throughput_mibs"]) for s in sizes]
    s_rss = [float(by_key[("single_64m", s)]["peak_rss_mib"]) for s in sizes]
    c_rss = [float(by_key[("conc_100", s)]["peak_rss_mib"]) for s in sizes]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 5.0), dpi=180)
    fig.suptitle("socks5d — Impacto de io_buffer_size en tiempo de ejecución", fontsize=13, fontweight="bold")
    idx = list(range(len(sizes)))
    w = 0.36

    b1 = ax1.bar([i - w / 2 for i in idx], s_tp, width=w, color=C_BLUE, label="1 cliente × 64 MiB")
    b2 = ax1.bar([i + w / 2 for i in idx], c_tp, width=w, color=C_ORANGE, label="100 clientes × 1 MiB")
    ax1.set_title("Throughput agregado")
    ax1.set_xlabel("io_buffer_size")
    ax1.set_ylabel("Throughput (MiB/s)")
    ax1.set_xticks(idx, size_labels)
    ax1.grid(True, axis="y", linestyle="--", alpha=0.5)
    ax1.legend()
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.annotate(f"{h:.0f}", (bar.get_x() + bar.get_width() / 2, h), textcoords="offset points", xytext=(0, 4), ha="center", fontsize=8)

    b3 = ax2.bar([i - w / 2 for i in idx], s_rss, width=w, color=C_GREEN, label="1 cliente × 64 MiB")
    b4 = ax2.bar([i + w / 2 for i in idx], c_rss, width=w, color=C_PURPLE, label="100 clientes × 1 MiB")
    ax2.set_title("Memoria RSS pico")
    ax2.set_xlabel("io_buffer_size")
    ax2.set_ylabel("RSS pico (MiB)")
    ax2.set_xticks(idx, size_labels)
    ax2.grid(True, axis="y", linestyle="--", alpha=0.5)
    ax2.legend()
    for bars in (b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(f"{h:.1f}", (bar.get_x() + bar.get_width() / 2, h), textcoords="offset points", xytext=(0, 4), ha="center", fontsize=8)

    fig.tight_layout()
    out3 = os.path.join(BENCH_DIR, "throughput_vs_bufsize.png")
    fig.savefig(out3, dpi=180)
    plt.close(fig)
    outputs.append(out3)

    return outputs


# ============================================================================
# Backend SVG puro (Python stdlib, sin dependencias externas)
# ============================================================================

class SvgCanvas:
    def __init__(self, width: int, height: int):
        self.width = width
        self.height = height
        self.els: List[str] = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f'<svg xmlns="http://www.w3.org/2000/svg" version="1.1" '
            f'width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
            f'font-family="{FONT_FAMILY}">',
            f'<rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff"/>',
        ]

    def add(self, snippet: str) -> None:
        self.els.append(snippet)

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        stroke: str = C_AXIS,
        width: float = 1.0,
        dash: str = "",
    ) -> None:
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{stroke}" stroke-width="{width:.1f}"{d}/>'
        )

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill: str,
        stroke: str = "none",
        rx: float = 2.0,
    ) -> None:
        self.add(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" '
            f'fill="{fill}" stroke="{stroke}" rx="{rx:.1f}"/>'
        )

    def polyline(self, pts: Sequence[Tuple[float, float]], stroke: str, width: float = 2.4) -> None:
        coords = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
        self.add(
            f'<polyline fill="none" stroke="{stroke}" stroke-width="{width:.1f}" '
            f'stroke-linejoin="round" stroke-linecap="round" points="{coords}"/>'
        )

    def circle(self, cx: float, cy: float, r: float, fill: str, stroke: str = "#ffffff") -> None:
        self.add(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>'
        )

    def text(
        self,
        x: float,
        y: float,
        content: str,
        size: int = 12,
        fill: str = C_TEXT,
        anchor: str = "middle",
        weight: str = "normal",
        rotate: Optional[float] = None,
    ) -> None:
        if rotate is not None:
            pos_attrs = f'x="0" y="0" transform="translate({x:.1f},{y:.1f}) rotate({rotate:.1f})"'
        else:
            pos_attrs = f'x="{x:.1f}" y="{y:.1f}"'
        self.add(
            f'<text {pos_attrs} font-family="{FONT_FAMILY}" font-style="normal" '
            f'font-size="{size}" fill="{fill}" text-anchor="{anchor}" '
            f'font-weight="{weight}">{escape(content)}</text>'
        )

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(self.els) + "\n</svg>\n")


def draw_line_panel(
    svg: SvgCanvas,
    box: Tuple[float, float, float, float],
    title: str,
    x_label: str,
    y_label: str,
    x_ticks: Sequence[str],
    series: Sequence[Tuple[str, Sequence[float], str]],
    log_y: bool = False,
    annotations: Optional[Sequence[Tuple[int, str, str]]] = None,
    annotate_first_series: bool = False,
    subtitle: str = "",
) -> None:
    bx, by, bw, bh = box
    ml, mr, mt, mb = 68.0, 24.0, 48.0, 56.0
    px, py = bx + ml, by + mt
    pw, ph = bw - ml - mr, bh - mt - mb

    # Borde suave del panel
    svg.rect(bx, by, bw, bh, fill="#fcfcfd", stroke="#e5e7eb", rx=6.0)
    svg.text(bx + bw / 2, by + 22, title, size=14, weight="bold")
    if subtitle:
        svg.text(bx + bw / 2, by + 38, subtitle, size=10, fill=C_MUTED)

    all_vals = [v for _, ys, _ in series for v in ys]
    if log_y:
        pos_vals = [max(v, 1e-3) for v in all_vals]
        min_exp = math.floor(math.log10(min(pos_vals)))
        max_exp = math.ceil(math.log10(max(pos_vals)))
        if max_exp == min_exp:
            max_exp += 1

        def y_map(v: float) -> float:
            lv = math.log10(max(v, 10.0 ** min_exp))
            return py + ph - ((lv - min_exp) / (max_exp - min_exp)) * ph

        for exp in range(min_exp, max_exp + 1):
            val = 10.0 ** exp
            yy = y_map(val)
            svg.line(px, yy, px + pw, yy, stroke=C_GRID, width=1.0, dash="4,3")
            lbl = f"{val:.0f}" if val >= 1 else f"{val:g}"
            svg.text(px - 8, yy + 4, lbl, size=10, fill=C_MUTED, anchor="end")
    else:
        y_max = nice_ceil(max(all_vals) * 1.15)
        y_min = 0.0

        def y_map(v: float) -> float:
            return py + ph - ((v - y_min) / (y_max - y_min)) * ph

        n_ticks = 5
        for i in range(n_ticks + 1):
            val = y_min + (y_max - y_min) * (i / n_ticks)
            yy = y_map(val)
            svg.line(px, yy, px + pw, yy, stroke=C_GRID, width=1.0, dash="4,3")
            lbl = f"{val:.0f}" if y_max >= 20 else f"{val:.1f}"
            svg.text(px - 8, yy + 4, lbl, size=10, fill=C_MUTED, anchor="end")

    n_x = len(x_ticks)
    x_step = pw / max(1, n_x - 1) if n_x > 1 else 0.0

    def x_map(i: int) -> float:
        return px + (pw / 2 if n_x == 1 else i * x_step)

    # Ejes
    svg.line(px, py, px, py + ph, stroke=C_AXIS, width=1.2)
    svg.line(px, py + ph, px + pw, py + ph, stroke=C_AXIS, width=1.2)

    for i, lbl in enumerate(x_ticks):
        xx = x_map(i)
        svg.line(xx, py + ph, xx, py + ph + 5, stroke=C_AXIS, width=1.0)
        svg.text(xx, py + ph + 19, lbl, size=10, fill=C_TEXT)

    svg.text(px + pw / 2, py + ph + 42, x_label, size=11, fill=C_AXIS, weight="bold")
    svg.text(bx + 18, py + ph / 2, y_label, size=11, fill=C_AXIS, weight="bold", rotate=-90)

    # Series
    for s_idx, (name, ys, color) in enumerate(series):
        pts = [(x_map(i), y_map(v)) for i, v in enumerate(ys)]
        svg.polyline(pts, stroke=color, width=2.4)
        for i, (xx, yy) in enumerate(pts):
            svg.circle(xx, yy, 4.2, fill=color)
            if annotate_first_series and s_idx == 0:
                val = ys[i]
                lbl = f"{val:.2f}" if val < 10 else f"{val:.0f}"
                if i == 0 and n_x > 1:
                    tx, anc = xx + 6.0, "start"
                elif i == n_x - 1 and n_x > 1:
                    tx, anc = xx - 4.0, "end"
                else:
                    tx, anc = xx, "middle"
                svg.text(tx, yy - 10, lbl, size=9, fill=C_TEXT, anchor=anc)

    if annotations:
        first_ys = series[0][1]
        for idx, txt, col in annotations:
            xx = x_map(idx)
            yy = y_map(first_ys[idx])
            lines = txt.split("\n")
            base_y = yy - 12 - (len(lines) - 1) * 11
            if idx == 0 and n_x > 1:
                tx, anc = xx + 8.0, "start"
            elif idx == n_x - 1 and n_x > 1:
                tx, anc = xx - 6.0, "end"
            elif idx >= 2 and idx + 1 < n_x and first_ys[idx + 1] > first_ys[idx] * 1.25:
                tx, anc = xx - 8.0, "end"
                base_y = yy - 8 - (len(lines) - 1) * 11
            else:
                tx, anc = xx, "middle"
            for li, ln in enumerate(lines):
                svg.text(
                    tx,
                    base_y + li * 11,
                    ln,
                    size=9,
                    fill=col,
                    anchor=anc,
                    weight="bold" if col == C_RED else "normal",
                )

    # Leyenda si hay múltiples series
    if len(series) > 1:
        lx = px + 10
        ly = py + 12
        for name, _, color in series:
            svg.line(lx, ly - 4, lx + 16, ly - 4, stroke=color, width=2.6)
            svg.circle(lx + 8, ly - 4, 3.2, fill=color)
            svg.text(lx + 22, ly, name, size=10, fill=C_TEXT, anchor="start")
            lx += 24 + len(name) * 6.5 + 12


def draw_grouped_bar_panel(
    svg: SvgCanvas,
    box: Tuple[float, float, float, float],
    title: str,
    x_label: str,
    y_label: str,
    categories: Sequence[str],
    groups: Sequence[Tuple[str, Sequence[float], str]],
    val_fmt: str = "{:.0f}",
) -> None:
    bx, by, bw, bh = box
    ml, mr, mt, mb = 68.0, 24.0, 56.0, 56.0
    px, py = bx + ml, by + mt
    pw, ph = bw - ml - mr, bh - mt - mb

    svg.rect(bx, by, bw, bh, fill="#fcfcfd", stroke="#e5e7eb", rx=6.0)
    svg.text(bx + bw / 2, by + 22, title, size=14, weight="bold")

    all_vals = [v for _, ys, _ in groups for v in ys]
    y_max = nice_ceil(max(all_vals) * 1.18)

    def y_map(v: float) -> float:
        return py + ph - (v / y_max) * ph

    for i in range(6):
        val = y_max * (i / 5.0)
        yy = y_map(val)
        svg.line(px, yy, px + pw, yy, stroke=C_GRID, width=1.0, dash="4,3")
        lbl = f"{val:.0f}" if y_max >= 20 else f"{val:.1f}"
        svg.text(px - 8, yy + 4, lbl, size=10, fill=C_MUTED, anchor="end")

    svg.line(px, py, px, py + ph, stroke=C_AXIS, width=1.2)
    svg.line(px, py + ph, px + pw, py + ph, stroke=C_AXIS, width=1.2)

    n_cat = len(categories)
    n_grp = len(groups)
    cat_w = pw / max(1, n_cat)
    bar_w = min(44.0, (cat_w * 0.72) / max(1, n_grp))

    for ci, cat in enumerate(categories):
        cx = px + ci * cat_w + cat_w / 2
        total_w = n_grp * bar_w + (n_grp - 1) * 6.0
        start_x = cx - total_w / 2
        for gi, (_, ys, color) in enumerate(groups):
            val = ys[ci]
            x = start_x + gi * (bar_w + 6.0)
            y = y_map(val)
            h = max(1.0, (py + ph) - y)
            svg.rect(x, y, bar_w, h, fill=color, rx=2.5)
            svg.text(x + bar_w / 2, y - 6, val_fmt.format(val), size=9, fill=C_TEXT)
        svg.text(cx, py + ph + 19, cat, size=10, fill=C_TEXT)

    svg.text(px + pw / 2, py + ph + 42, x_label, size=11, fill=C_AXIS, weight="bold")
    svg.text(bx + 18, py + ph / 2, y_label, size=11, fill=C_AXIS, weight="bold", rotate=-90)

    # Leyenda superior centrada bajo el título
    lx = px + 10
    ly = by + 42
    for name, _, color in groups:
        svg.rect(lx, ly - 9, 12, 10, fill=color, rx=2.0)
        svg.text(lx + 17, ly, name, size=10, fill=C_TEXT, anchor="start")
        lx += 24 + len(name) * 6.2 + 16


def generate_with_svg(conc: List[Dict[str, str]], buf: List[Dict[str, str]]) -> List[str]:
    outputs: List[str] = []
    xs_labels = [row["concurrency"] for row in conc]
    agg_tp = [float(row["agg_throughput_mibs"]) for row in conc]
    cli_tp = [float(row["per_client_throughput_mibs"]) for row in conc]
    p50 = [float(row["lat_p50_ms"]) for row in conc]
    p95 = [float(row["lat_p95_ms"]) for row in conc]
    p99 = [float(row["lat_p99_ms"]) for row in conc]
    rss = [float(row["peak_rss_mib"]) for row in conc]
    fds = [int(row["peak_fds"]) for row in conc]

    # 1. throughput_vs_concurrency.svg
    svg1 = SvgCanvas(1200, 520)
    svg1.text(600, 28, "socks5d — Escalabilidad de Throughput vs. Concurrencia", size=17, weight="bold")
    draw_line_panel(
        svg1,
        (24, 48, 564, 448),
        title="Throughput agregado (MiB/s)",
        x_label="Clientes concurrentes",
        y_label="Throughput agregado (MiB/s)",
        x_ticks=xs_labels,
        series=[("Agregado", agg_tp, C_BLUE)],
        annotate_first_series=True,
    )
    draw_line_panel(
        svg1,
        (612, 48, 564, 448),
        title="Throughput promedio por cliente (escala log)",
        x_label="Clientes concurrentes",
        y_label="Throughput por cliente (MiB/s)",
        x_ticks=xs_labels,
        series=[("Por cliente", cli_tp, C_ORANGE)],
        log_y=True,
        annotate_first_series=True,
    )
    out1 = os.path.join(BENCH_DIR, "throughput_vs_concurrency.svg")
    svg1.save(out1)
    outputs.append(out1)

    # 2. latency_rss_vs_concurrency.svg
    svg2 = SvgCanvas(1200, 520)
    svg2.text(600, 28, "socks5d — Latencia (p50/p95/p99) y Memoria RSS vs. Concurrencia", size=17, weight="bold")
    draw_line_panel(
        svg2,
        (24, 48, 564, 448),
        title="Latencia de conexión + primer byte",
        x_label="Clientes concurrentes",
        y_label="Latencia (ms)",
        x_ticks=xs_labels,
        series=[
            ("p50", p50, C_GREEN),
            ("p95", p95, C_ORANGE),
            ("p99", p99, C_RED),
        ],
    )
    rss_ann = [
        (i, f"{r:.1f} MiB\n({fd} FDs)", C_RED if fd > 1024 else C_AXIS)
        for i, (r, fd) in enumerate(zip(rss, fds))
    ]
    draw_line_panel(
        svg2,
        (612, 48, 564, 448),
        title="Memoria RSS pico y descriptores activos",
        subtitle="Etiquetas en rojo indican > 1024 FDs activos (superando FD_SETSIZE)",
        x_label="Clientes concurrentes",
        y_label="RSS pico (MiB)",
        x_ticks=xs_labels,
        series=[("RSS pico", rss, C_PURPLE)],
        annotations=rss_ann,
    )
    out2 = os.path.join(BENCH_DIR, "latency_rss_vs_concurrency.svg")
    svg2.save(out2)
    outputs.append(out2)

    # 3. throughput_vs_bufsize.svg
    sizes = sorted({int(r["bufsize_bytes"]) for r in buf})
    size_labels = [fmt_bufsize(s) for s in sizes]
    by_key = {(r["workload"], int(r["bufsize_bytes"])): r for r in buf}
    s_tp = [float(by_key[("single_64m", s)]["agg_throughput_mibs"]) for s in sizes]
    c_tp = [float(by_key[("conc_100", s)]["agg_throughput_mibs"]) for s in sizes]
    s_rss = [float(by_key[("single_64m", s)]["peak_rss_mib"]) for s in sizes]
    c_rss = [float(by_key[("conc_100", s)]["peak_rss_mib"]) for s in sizes]

    svg3 = SvgCanvas(1200, 520)
    svg3.text(600, 28, "socks5d — Impacto de io_buffer_size en caliente (Throughput y RSS)", size=17, weight="bold")
    draw_grouped_bar_panel(
        svg3,
        (24, 48, 564, 448),
        title="Throughput agregado por tamaño de buffer",
        x_label="io_buffer_size",
        y_label="Throughput (MiB/s)",
        categories=size_labels,
        groups=[
            ("1 cliente × 64 MiB", s_tp, C_BLUE),
            ("100 clientes × 1 MiB", c_tp, C_ORANGE),
        ],
        val_fmt="{:.0f}",
    )
    draw_grouped_bar_panel(
        svg3,
        (612, 48, 564, 448),
        title="Memoria RSS pico por tamaño de buffer",
        x_label="io_buffer_size",
        y_label="RSS pico (MiB)",
        categories=size_labels,
        groups=[
            ("1 cliente × 64 MiB", s_rss, C_GREEN),
            ("100 clientes × 1 MiB", c_rss, C_PURPLE),
        ],
        val_fmt="{:.1f}",
    )
    out3 = os.path.join(BENCH_DIR, "throughput_vs_bufsize.svg")
    svg3.save(out3)
    outputs.append(out3)

    return outputs


def rasterize_svgs_with_imagemagick(svg_paths: Sequence[str]) -> List[str]:
    convert_bin = shutil.which("convert")
    if convert_bin is None:
        return []
    png_paths: List[str] = []
    for svg_path in svg_paths:
        png_path = os.path.splitext(svg_path)[0] + ".png"
        subprocess.run(
            [convert_bin, "-density", "192", svg_path, png_path],
            check=True,
        )
        png_paths.append(png_path)
    return png_paths


def main() -> None:
    conc = load_csv(CONC_CSV)
    buf = load_csv(BUF_CSV)
    os.makedirs(BENCH_DIR, exist_ok=True)

    try:
        import matplotlib  # noqa: F401
        backend = "matplotlib (PNG 180 DPI)"
        outputs = generate_with_matplotlib(conc, buf)
    except ImportError:
        outputs = generate_with_svg(conc, buf)
        pngs = rasterize_svgs_with_imagemagick(outputs)
        if pngs:
            backend = "stdlib SVG + ImageMagick PNG (192 DPI)"
            outputs.extend(pngs)
        else:
            backend = "stdlib SVG"

    print(f"Gráficos generados con {backend}:")
    for p in outputs:
        print(f"  - {p}")


if __name__ == "__main__":
    main()
