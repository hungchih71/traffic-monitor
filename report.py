#!/usr/bin/env python3
"""Muse 流量監控 - 報表產生器

從 traffic.db 計算每台設備 / 每個介面的流量率，輸出：
  - HTML 報表（含趨勢圖、平均/尖峰/P95、總流量、錯誤數、可用率）
  - CSV 明細（可再用 Excel 樞紐分析）

用法：
  python3 report.py --hours 24 --out reports/report.html --csv reports/detail.csv
  python3 report.py --days 7
"""
import argparse
import csv
import html
import sqlite3
import time
from collections import defaultdict


def fmt_bps(bps):
    if bps is None:
        return "-"
    for unit, scale in (("Gbps", 1e9), ("Mbps", 1e6), ("Kbps", 1e3)):
        if bps >= scale:
            return f"{bps / scale:.2f} {unit}"
    return f"{bps:.0f} bps"


def fmt_bytes(n):
    for unit, scale in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if n >= scale:
            return f"{n / scale:.2f} {unit}"
    return f"{n:.0f} B"


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(len(ordered) * pct / 100))
    return ordered[idx]


def load_series(conn, since):
    """Return {(device, type, interface): [(ts, in_bps, out_bps, in_err_d, out_err_d, speed)]}"""
    cur = conn.execute(
        "SELECT ts, device, device_type, interface, in_octets, out_octets,"
        " in_errors, out_errors, speed_mbps, reachable FROM samples"
        " WHERE ts >= ? ORDER BY device, interface, ts", (since,))
    raw = defaultdict(list)
    availability = defaultdict(lambda: [0, 0])  # device -> [ok, total]
    for ts, device, dtype, iface, in_o, out_o, in_e, out_e, speed, reach in cur:
        availability[device][1] += 1
        availability[device][0] += 1 if reach else 0
        if in_o is None:
            continue
        raw[(device, dtype, iface)].append((ts, in_o, out_o, in_e, out_e, speed))

    series = {}
    for key, points in raw.items():
        rates = []
        for prev, cur_p in zip(points, points[1:]):
            dt = cur_p[0] - prev[0]
            if dt <= 0:
                continue
            d_in = cur_p[1] - prev[1]
            d_out = cur_p[2] - prev[2]
            if d_in < 0 or d_out < 0:
                continue  # counter reset / device reboot: skip this interval
            rates.append((cur_p[0], d_in * 8 / dt, d_out * 8 / dt,
                          max(0, (cur_p[3] or 0) - (prev[3] or 0)),
                          max(0, (cur_p[4] or 0) - (prev[4] or 0)),
                          cur_p[5]))
        if rates:
            series[key] = rates
    return series, availability


def svg_chart(points, width=860, height=180):
    """points: [(ts, in_bps, out_bps)] -> inline SVG polyline chart."""
    if len(points) < 2:
        return "<p>資料不足</p>"
    t0, t1 = points[0][0], points[-1][0]
    peak = max(max(p[1], p[2]) for p in points) or 1
    pad = 6

    def coords(idx):
        out = []
        for p in points:
            x = pad + (p[0] - t0) / max(1, t1 - t0) * (width - 2 * pad)
            y = height - pad - p[idx] / peak * (height - 2 * pad)
            out.append(f"{x:.1f},{y:.1f}")
        return " ".join(out)

    ticks=""
    step=86400 if t1-t0>7*86400 else (3*3600 if t1-t0>12*3600 else 3600)
    tt=(t0//step+1)*step
    while tt<=t1:
        x=pad+(tt-t0)/max(1,t1-t0)*(width-2*pad)
        label=time.strftime("%m/%d %H:%M", time.localtime(tt))
        anchor="middle"
        ticks+=f'<line x1="{x:.1f}" y1="{height-pad}" x2="{x:.1f}" y2="{height-pad+4}" stroke="#999"/><text x="{x:.1f}" y="{height+14}" font-size="10" fill="#555" text-anchor="{anchor}">{label}</text>'
        tt+=step
    peak_p=max(points, key=lambda p:max(p[1],p[2]))
    peak_time=time.strftime("%Y-%m-%d %H:%M", time.localtime(peak_p[0]))
    return (
        f'<svg width="{width}" height="{height+18}" '
        f'style="background:#fafafa;border:1px solid #ddd;max-width:100%">'
        f'<polyline fill="none" stroke="#2563eb" stroke-width="1.5" points="{coords(1)}"/>'
        f'<polyline fill="none" stroke="#dc2626" stroke-width="1.5" points="{coords(2)}"/>'
        f'<text x="{pad}" y="14" font-size="11" fill="#555">peak {fmt_bps(peak)} @ {peak_time}</text>'
        f'{ticks}</svg>'
        f'<div style="font-size:12px;color:#555">'
        f'<span style="color:#2563eb">■</span> Inbound&nbsp;&nbsp;'
        f'<span style="color:#dc2626">■</span> Outbound</div>')


def build_report(db_path, hours, out_html, out_csv):
    since = int(time.time()) - hours * 3600
    conn = sqlite3.connect(db_path)
    series, availability = load_series(conn, since)

    rows_html = []
    charts_html = []
    csv_rows = []
    for (device, dtype, iface), rates in sorted(series.items()):
        in_rates = [r[1] for r in rates]
        out_rates = [r[2] for r in rates]
        total_in = sum(r[1] for r in rates)  # approx via rate sum below
        # total bytes from rate * interval is approximated by avg rate * span
        span = rates[-1][0] - rates[0][0]
        total_in_bytes = (sum(in_rates) / len(in_rates) / 8) * span
        total_out_bytes = (sum(out_rates) / len(out_rates) / 8) * span
        errors = sum(r[3] + r[4] for r in rates)
        speed = rates[-1][5]
        util = None
        if speed:
            util = max(percentile(in_rates, 95), percentile(out_rates, 95)) / (speed * 1e6) * 100
        ok, total = availability[device]
        avail = ok / total * 100 if total else 100
        warn = ' style="background:#fef2f2"' if (util and util > 80) or errors > 100 else ""
        rows_html.append(
            f"<tr{warn}><td>{html.escape(device)}</td><td>{html.escape(dtype)}</td>"
            f"<td>{html.escape(iface)}</td>"
            f"<td>{fmt_bps(sum(in_rates)/len(in_rates))}</td>"
            f"<td>{fmt_bps(max(in_rates))}<br><small>{time.strftime('%m/%d %H:%M', time.localtime(max(rates,key=lambda r:r[1])[0]))}</small></td>"
            f"<td>{fmt_bps(percentile(in_rates, 95))}</td>"
            f"<td>{fmt_bps(sum(out_rates)/len(out_rates))}</td>"
            f"<td>{fmt_bps(max(out_rates))}<br><small>{time.strftime('%m/%d %H:%M', time.localtime(max(rates,key=lambda r:r[2])[0]))}</small></td>"
            f"<td>{fmt_bps(percentile(out_rates, 95))}</td>"
            f"<td>{fmt_bytes(total_in_bytes)}</td>"
            f"<td>{fmt_bytes(total_out_bytes)}</td>"
            f"<td>{errors}</td>"
            f"<td>{f'{util:.1f}%' if util is not None else '-'}</td>"
            f"<td>{avail:.1f}%</td></tr>")
        charts_html.append(
            f"<h3>{html.escape(device)} / {html.escape(iface)}</h3>"
            + svg_chart([(r[0], r[1], r[2]) for r in rates]))
        for r in rates:
            csv_rows.append([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0])),
                             device, dtype, iface,
                             f"{r[1]/1e6:.3f}", f"{r[2]/1e6:.3f}", r[3], r[4]])

    generated = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    doc = f"""<!DOCTYPE html>
<html lang="zh-TW"><head><meta charset="utf-8">
<title>Muse 流量監控報表</title>
<style>
body{{font-family:"Microsoft JhengHei",sans-serif;margin:24px;color:#222}}
table{{border-collapse:collapse;font-size:13px}}
th,td{{border:1px solid #ccc;padding:5px 8px;text-align:right}}
th{{background:#1f3a5f;color:#fff}}
td:first-child,td:nth-child(2),td:nth-child(3){{text-align:left}}
</style></head><body>
<h2>Muse 流量監控報表</h2>
<p>期間：最近 {hours} 小時｜產生時間：{generated}｜
紅底列 = P95 使用率 &gt; 80% 或錯誤數 &gt; 100，需留意</p>
<table>
<tr><th>設備</th><th>類型</th><th>介面</th>
<th>In 平均</th><th>In 尖峰</th><th>In P95</th>
<th>Out 平均</th><th>Out 尖峰</th><th>Out P95</th>
<th>In 總量</th><th>Out 總量</th><th>錯誤</th><th>P95 使用率</th><th>可用率</th></tr>
{''.join(rows_html) if rows_html else '<tr><td colspan="14">無資料，請先執行 collector.py</td></tr>'}
</table>
{''.join(charts_html)}
</body></html>"""

    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(doc)
    if out_csv:
        with open(out_csv, "w", newline="", encoding="utf-8-sig") as fh:
            writer = csv.writer(fh)
            writer.writerow(["time", "device", "type", "interface",
                             "in_mbps", "out_mbps", "in_errors", "out_errors"])
            writer.writerows(csv_rows)
    print(f"report: {out_html}" + (f", csv: {out_csv}" if out_csv else ""))
    return len(series)


def main():
    parser = argparse.ArgumentParser(description="Muse 流量監控報表")
    parser.add_argument("--db", default="traffic.db")
    parser.add_argument("--hours", type=int, default=24)
    parser.add_argument("--days", type=int, default=0)
    parser.add_argument("--out", default="reports/report.html")
    parser.add_argument("--csv", default="reports/detail.csv")
    args = parser.parse_args()
    hours = args.days * 24 if args.days else args.hours
    build_report(args.db, hours, args.out, args.csv)


if __name__ == "__main__":
    main()
