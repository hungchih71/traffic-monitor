#!/usr/bin/env python3
"""Muse 流量監控 - 即時儀表板

唯讀讀取 traffic.db，提供區網瀏覽器介面（預設 http://<監控主機>:8080）。
純 Python 標準函式庫，無需安裝套件。

用法：
  python3 dashboard.py --db traffic.db --port 8080
"""
import argparse
import json
import os
import re
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from alerter import recent_events
from report import load_series, percentile, fmt_bps, fmt_bytes

DB_PATH = "traffic.db"
CONFIG_PATH = "config.json"

PAGE = """<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>流量監控儀表板</title>
<style>
 body{font-family:-apple-system,"PingFang TC","Microsoft JhengHei",sans-serif;
      background:#0f1420;color:#e6ebf2;margin:0;padding:16px}
 h1{font-size:20px;margin:0 0 4px}
 .sub{color:#8fa0b5;font-size:13px;margin-bottom:12px}
 .bar{margin-bottom:14px}
 button{background:#1c2637;color:#e6ebf2;border:1px solid #33445e;border-radius:8px;
        padding:6px 14px;margin-right:6px;cursor:pointer;font-size:14px}
 button.on{background:#2563eb;border-color:#2563eb}
 .card{background:#161e2d;border:1px solid #26334a;border-radius:12px;
       padding:14px 16px;margin-bottom:14px}
 .title{font-size:16px;font-weight:600;margin-bottom:2px}
 .meta{color:#8fa0b5;font-size:12px;margin-bottom:8px}
 .nums{display:flex;flex-wrap:wrap;gap:18px;font-size:13px;margin:8px 0}
 .nums b{font-size:16px}
 .in{color:#4da3ff}.out{color:#ff7a7a}
 canvas{width:100%;height:190px;display:block}
 input,select{background:#0f1420;color:#e6ebf2;border:1px solid #33445e;
        border-radius:8px;padding:6px 10px;font-size:14px}
 .del{background:#3a1d24;border-color:#6e2b3a;padding:2px 10px;font-size:12px}
 .legend{font-size:12px;color:#8fa0b5}
</style></head><body>
<h1>流量監控儀表板</h1>
<div class="sub" id="updated">載入中…</div>
<div class="bar" id="ranges"></div>
<div class="card">
 <div class="title">裝置管理</div>
 <div class="meta">新增裝置會寫入 config，收集器下一分鐘自動生效。社群名稱沿用既有設定，不需輸入。</div>
 <div class="nums" style="align-items:center">
  <input id="dname" placeholder="名稱 例 NAS" size="14">
  <select id="dtype">
   <option value="network">網路設備</option><option value="server">Server</option>
   <option value="storage">Storage</option><option value="pc">PC</option>
  </select>
  <input id="dhost" placeholder="IP 例 192.168.2.50" size="16">
  <input id="difaces" placeholder="介面（選填，逗號分隔）" size="22">
  <button id="dadd">加入裝置</button>
  <span id="dmsg"></span>
 </div>
 <div id="dlist" class="meta"></div>
</div>
<div class="card">
 <div class="title">告警事件</div>
 <div id="alerts" class="meta">載入中…</div>
</div>
<div id="cards"></div>
<script>
let hours = 6;
const ranges = [[1,"1 小時"],[6,"6 小時"],[24,"24 小時"],[168,"7 天"]];
const bar = document.getElementById('ranges');
ranges.forEach(([h,label])=>{
  const b=document.createElement('button'); b.textContent=label;
  if(h===hours)b.className='on';
  b.onclick=()=>{hours=h;[...bar.children].forEach(x=>x.className='');b.className='on';load();};
  bar.appendChild(b);
});
function draw(cv, pts){
  const dpr=window.devicePixelRatio||1, w=cv.clientWidth, h=cv.clientHeight;
  cv.width=w*dpr; cv.height=h*dpr;
  const ctx=cv.getContext('2d'); ctx.scale(dpr,dpr);
  if(pts.length<2){ctx.fillStyle='#8fa0b5';ctx.fillText('資料不足',10,20);return;}
  const t0=pts[0][0], t1=pts[pts.length-1][0];
  const peak=Math.max(...pts.map(p=>Math.max(p[1],p[2])),1);
  ctx.strokeStyle='#26334a';
  for(let i=1;i<4;i++){const y=h*i/4;ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(w,y);ctx.stroke();}
  const line=(idx,color)=>{
    ctx.strokeStyle=color;ctx.lineWidth=1.6;ctx.beginPath();
    pts.forEach((p,i)=>{
      const x=(p[0]-t0)/Math.max(1,t1-t0)*w, y=h-18-(p[idx]/peak)*(h-28);
      i?ctx.lineTo(x,y):ctx.moveTo(x,y);
    });ctx.stroke();
  };
  line(1,'#4da3ff'); line(2,'#ff7a7a');
  ctx.fillStyle='#8fa0b5'; ctx.font='10px sans-serif';
  const step=(t1-t0)>7*86400?86400:((t1-t0)>12*3600?3*3600:3600);
  for(let tt=Math.ceil(t0/step)*step;tt<=t1;tt+=step){
    const x=(tt-t0)/Math.max(1,t1-t0)*w;
    const d=new Date(tt*1000);
    const label=(d.getMonth()+1)+'/'+d.getDate()+' '+String(d.getHours()).padStart(2,'0')+':'+String(d.getMinutes()).padStart(2,'0');
    ctx.textAlign='center';
    ctx.fillText(label,x,h-2);
  }
}
async function load(){
  try{
    const r=await fetch('/api/data?hours='+hours);
    const d=await r.json();
    document.getElementById('updated').textContent=
      '更新於 '+d.generated_at+'（每 60 秒自動刷新）';
    const box=document.getElementById('cards'); box.innerHTML='';
    d.interfaces.forEach(it=>{
      const card=document.createElement('div'); card.className='card';
      card.innerHTML=
        '<div class="title">'+it.device+' · '+it.interface+'</div>'+
        '<div class="meta">'+it.type+(it.speed?' · '+it.speed+' Mbps':'')+
        ' · 可用率 '+it.availability+'%</div>'+
        '<div class="nums">'+
        '<span>目前 In <b class="in">'+it.cur_in+'</b></span>'+
        '<span>目前 Out <b class="out">'+it.cur_out+'</b></span>'+
        '<span>P95 In <b>'+it.p95_in+'</b></span>'+
        '<span>P95 Out <b>'+it.p95_out+'</b></span>'+
        '<span>尖峰 In <b>'+it.peak_in+'</b> '+it.peak_in_time+'</span>'+
        '<span>尖峰 Out <b>'+it.peak_out+'</b> '+it.peak_out_time+'</span>'+
        '<span>總量 <b>'+it.total+'</b></span>'+
        '<span>錯誤 <b>'+it.errors+'</b></span></div>'+
        '<canvas></canvas>'+
        '<div class="legend"><span class="in">— Inbound</span> '+
        '<span class="out">— Outbound</span> · 尖峰 '+it.peak_all+'</div>';
      box.appendChild(card);
      draw(card.querySelector('canvas'), it.points);
    });
    document.getElementById('alerts').innerHTML = d.alerts.length
      ? d.alerts.map(a=>(a.kind==='firing'?'🔴 ':'🟢 ')+a.time+' '+a.message).join('<br>')
      : '尚無告警事件';
    if(!d.interfaces.length) box.innerHTML='<div class="card">尚無資料</div>';
  }catch(e){
    document.getElementById('updated').textContent='讀取失敗，60 秒後重試';
  }
}
async function loadDevices(){
  const r=await fetch('/api/devices'); const d=await r.json();
  document.getElementById('dlist').innerHTML =
    d.devices.map(x=>x.name+'（'+x.host+'） '+
      '<button class="del" data-name="'+x.name+'">刪除</button>'
    ).join('　');
  document.querySelectorAll('#dlist .del').forEach(b=>{
    b.onclick=()=>delDevice(b.dataset.name);
  });
}
async function delDevice(name){
  if(!confirm('刪除裝置 '+name+'？歷史資料會保留。'))return;
  await fetch('/api/devices?name='+encodeURIComponent(name),{method:'DELETE'});
  loadDevices(); load();
}
document.getElementById('dadd').onclick=async()=>{
  const body={name:document.getElementById('dname').value.trim(),
    type:document.getElementById('dtype').value,
    host:document.getElementById('dhost').value.trim(),
    interfaces:document.getElementById('difaces').value.trim()};
  const r=await fetch('/api/devices',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  document.getElementById('dmsg').textContent=d.message;
  if(d.ok){loadDevices(); setTimeout(load,65000);}
};
load(); loadDevices(); setInterval(load,60000);
</script></body></html>"""


def api_data(hours):
    since = int(time.time()) - int(hours * 3600)
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    try:
        series, availability = load_series(conn, since)
        alerts = recent_events(conn)
    finally:
        conn.close()
    interfaces = []
    for (device, dtype, iface), rates in sorted(series.items()):
        ins = [r[1] for r in rates]
        outs = [r[2] for r in rates]
        ok, total = availability.get(device, [0, 0])
        # downsample to at most ~720 points for the chart
        step = max(1, len(rates) // 720)
        points = [[r[0], round(r[1]), round(r[2])] for r in rates[::step]]
        interfaces.append({
            "device": device, "type": dtype, "interface": iface,
            "speed": rates[-1][5],
            "availability": round(100 * ok / total, 1) if total else 0,
            "cur_in": fmt_bps(ins[-1]), "cur_out": fmt_bps(outs[-1]),
            "p95_in": fmt_bps(percentile(ins, 95)),
            "p95_out": fmt_bps(percentile(outs, 95)),
            "peak_in": fmt_bps(max(ins)), "peak_out": fmt_bps(max(outs)),
            "peak_in_time": time.strftime("%m/%d %H:%M", time.localtime(rates[ins.index(max(ins))][0])),
            "peak_out_time": time.strftime("%m/%d %H:%M", time.localtime(rates[outs.index(max(outs))][0])),
            "peak_all": fmt_bps(max(max(ins), max(outs))),
            "total": fmt_bytes(sum(ins) / 8 * 60 + sum(outs) / 8 * 60),
            "errors": sum(r[3] + r[4] for r in rates),
            "points": points,
        })
    return {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "hours": hours,
        "interfaces": interfaces,
        "alerts": alerts,
    }


def read_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"devices": []}


def write_config(config):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_PATH)


def add_device(payload):
    name = str(payload.get("name", "")).strip()
    host = str(payload.get("host", "")).strip()
    dtype = str(payload.get("type", "network")).strip()
    if dtype not in ("network", "server", "storage", "pc"):
        dtype = "network"
    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", name):
        return False, "名稱只能用英文、數字、-、_"
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,63}", host):
        return False, "IP 或主機名稱格式不對"
    config = read_config()
    if any(d.get("name") == name for d in config["devices"]):
        return False, "名稱已存在"
    device = {"name": name, "type": dtype, "host": host,
              "community_env": "SNMP_COMMUNITY"}
    ifaces = [s.strip() for s in str(payload.get("interfaces", "")).split(",")
              if s.strip()]
    if ifaces:
        device["interfaces"] = ifaces
    config["devices"].append(device)
    write_config(config)
    return True, f"已加入 {name}，約一分鐘後開始收集"


def delete_device(name):
    config = read_config()
    before = len(config["devices"])
    config["devices"] = [d for d in config["devices"] if d.get("name") != name]
    if len(config["devices"]) == before:
        return False, "找不到裝置"
    write_config(config)
    return True, f"已刪除 {name}"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/devices":
            devices = [{"name": d.get("name"), "host": d.get("host"),
                        "type": d.get("type", "network")}
                       for d in read_config()["devices"]]
            body = json.dumps({"devices": devices}, ensure_ascii=False).encode()
            ctype = "application/json; charset=utf-8"
        elif parsed.path == "/api/data":
            try:
                hours = float(parse_qs(parsed.query).get("hours", ["6"])[0])
            except ValueError:
                hours = 6
            hours = min(max(hours, 0.25), 24 * 30)
            body = json.dumps(api_data(hours), ensure_ascii=False).encode()
            ctype = "application/json; charset=utf-8"
        elif parsed.path in ("/", "/index.html"):
            body = PAGE.encode()
            ctype = "text/html; charset=utf-8"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


    def _reply_json(self, ok, message):
        body = json.dumps({"ok": ok, "message": message},
                          ensure_ascii=False).encode()
        self.send_response(200 if ok else 400)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if urlparse(self.path).path != "/api/devices":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            payload = {}
        ok, message = add_device(payload)
        self._reply_json(ok, message)

    def do_DELETE(self):
        parsed = urlparse(self.path)
        if parsed.path != "/api/devices":
            self.send_error(404)
            return
        name = parse_qs(parsed.query).get("name", [""])[0]
        ok, message = delete_device(name)
        self._reply_json(ok, message)

    def log_message(self, *args):
        pass


def main():
    global DB_PATH, CONFIG_PATH
    ap = argparse.ArgumentParser(description="流量監控即時儀表板")
    ap.add_argument("--db", default="traffic.db")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    DB_PATH = args.db
    CONFIG_PATH = args.config
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"dashboard on http://{args.host}:{args.port} (db={DB_PATH})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
