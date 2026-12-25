#!/usr/bin/env python3
"""Muse 流量監控 - 告警引擎

collector 每輪收集完呼叫 check_alerts()，規則：
  device_down      SNMP 失敗且 ping 不通，連續 N 輪 -> 告警，恢復時通知
  snmp_fail        ping 通但 SNMP 失敗，連續 N 輪（多半 community/ACL 問題）
  interface_down   介面 oper_status != up，連續 N 輪
  utilization_high 使用率連續 N 輪超過門檻（可用 link_mbps 覆寫線路速率，
                   例如 wan1 介面報 1000Mbps 但實際線路 300M）
  error_surge      單輪錯誤數增量超過門檻

防洗版：同一告警 active 期間不重複通知（cooldown 內），恢復才再通知一次。
狀態存 alert_state，事件存 alert_events，儀表板直接讀事件表。

通知管道（config.json 的 alerts 區塊，密碼/token 一律走環境變數）：
  log      只寫 journal（預設，不設定任何管道時用這個）
  email    SMTP，alerts.email {host, port, user, from, to[], password_env}
  telegram alerts.telegram {chat_id, token_env}
  webhook  alerts.webhook {url}，POST JSON {text, ...}（Slack/Discord 相容格式）
"""
import json
import os
import smtplib
import sqlite3
import sys
import time
import urllib.request
from email.message import EmailMessage

DEFAULTS = {
    "enabled": True,
    "device_down_cycles": 2,
    "snmp_fail_cycles": 3,
    "interface_down_cycles": 2,
    "utilization_pct": 80,
    "utilization_cycles": 3,
    "error_delta": 100,
    "cooldown_minutes": 30,
    "link_mbps": {},          # {"FortiGate-60E/wan1": 300}
    "email": None,
    "telegram": None,
    "webhook": None,
}


def init_alert_tables(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alert_state (
            key TEXT PRIMARY KEY,
            streak INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 0,
            since INTEGER,
            last_notified INTEGER
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alert_events (
            ts INTEGER NOT NULL,
            key TEXT NOT NULL,
            kind TEXT NOT NULL,       -- firing / resolved
            message TEXT NOT NULL
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_events "
                 "ON alert_events(ts DESC)")
    conn.commit()


def _fmt_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


# ---------- 通知管道 ----------

def _send_email(cfg, subject, body):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.get("from") or cfg["user"]
    msg["To"] = ", ".join(cfg["to"])
    msg.set_content(body)
    password = os.environ.get(cfg.get("password_env", ""), "")
    with smtplib.SMTP(cfg["host"], cfg.get("port", 587), timeout=15) as smtp:
        smtp.starttls()
        if cfg.get("user"):
            smtp.login(cfg["user"], password)
        smtp.send_message(msg)


def _send_telegram(cfg, text):
    token = os.environ.get(cfg.get("token_env", ""), "")
    if not token:
        raise RuntimeError("telegram token env not set")
    data = json.dumps({"chat_id": cfg["chat_id"], "text": text}).encode()
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=15).read()


def _send_webhook(cfg, text):
    data = json.dumps({"text": text, "content": text}).encode()
    req = urllib.request.Request(
        cfg["url"], data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=15).read()


def notify(alert_cfg, subject, body):
    """送到所有已設定的管道；單一管道失敗不影響其他管道與收集。"""
    sent = []
    text = f"{subject}\n{body}"
    channels = []
    if alert_cfg.get("email"):
        channels.append(("email", lambda: _send_email(
            alert_cfg["email"], subject, body)))
    if alert_cfg.get("telegram"):
        channels.append(("telegram", lambda: _send_telegram(
            alert_cfg["telegram"], text)))
    if alert_cfg.get("webhook"):
        channels.append(("webhook", lambda: _send_webhook(
            alert_cfg["webhook"], text)))
    if not channels:
        print(f"[alert] {subject} | {body}")
        return ["log"]
    for name, fn in channels:
        try:
            fn()
            sent.append(name)
        except Exception as exc:  # noqa: BLE001 - 通知失敗只記錄
            print(f"[alert] {name} failed: {exc}", file=sys.stderr)
    return sent


# ---------- 狀態機 ----------

def _update_state(conn, alert_cfg, ts, key, bad, need_cycles,
                  firing_msg, resolved_msg):
    """bad=True 累積 streak，達門檻且未 active 時觸發；bad=False 且 active 時恢復。"""
    row = conn.execute(
        "SELECT streak, active, since, last_notified FROM alert_state "
        "WHERE key=?", (key,)).fetchone()
    streak, active, since, last_notified = row or (0, 0, None, None)
    cooldown = alert_cfg["cooldown_minutes"] * 60

    if bad:
        streak += 1
        if streak >= need_cycles and not active:
            active, since = 1, ts
            if not last_notified or ts - last_notified >= cooldown:
                notify(alert_cfg, f"🔴 告警：{firing_msg}",
                       f"時間 {_fmt_ts(ts)}\n連續 {streak} 輪異常")
                last_notified = ts
            conn.execute("INSERT INTO alert_events VALUES (?,?,?,?)",
                         (ts, key, "firing", firing_msg))
    else:
        if active:
            mins = max(1, round((ts - (since or ts)) / 60))
            notify(alert_cfg, f"🟢 恢復：{resolved_msg}",
                   f"時間 {_fmt_ts(ts)}\n異常持續約 {mins} 分鐘")
            conn.execute("INSERT INTO alert_events VALUES (?,?,?,?)",
                         (ts, key, "resolved", resolved_msg))
        streak, active, since = 0, 0, None

    conn.execute(
        "INSERT INTO alert_state VALUES (?,?,?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET streak=excluded.streak, "
        "active=excluded.active, since=excluded.since, "
        "last_notified=excluded.last_notified",
        (key, streak, active, since, last_notified))


# ---------- 規則檢查 ----------

def check_alerts(conn, config, ts=None):
    alert_cfg = {**DEFAULTS, **(config.get("alerts") or {})}
    if not alert_cfg["enabled"]:
        return
    ts = ts or int(time.time())
    init_alert_tables(conn)

    for device in config["devices"]:
        name = device["name"]
        latest = conn.execute(
            "SELECT interface, reachable FROM samples WHERE device=? "
            "AND ts=(SELECT MAX(ts) FROM samples WHERE device=?)",
            (name, name)).fetchall()
        if not latest:
            continue
        unreachable = [r for r in latest if r[0] == "(unreachable)"]

        if unreachable:
            ping_ok = unreachable[0][1] == 1
            _update_state(
                conn, alert_cfg, ts, f"device_down:{name}",
                bad=not ping_ok, need_cycles=alert_cfg["device_down_cycles"],
                firing_msg=f"{name} 斷線（SNMP 與 ping 皆無回應）",
                resolved_msg=f"{name} 已恢復")
            _update_state(
                conn, alert_cfg, ts, f"snmp_fail:{name}",
                bad=ping_ok, need_cycles=alert_cfg["snmp_fail_cycles"],
                firing_msg=f"{name} SNMP 無回應但 ping 通（檢查 community/ACL）",
                resolved_msg=f"{name} SNMP 已恢復")
            continue

        # 裝置正常：兩個裝置級告警都往恢復方向走
        _update_state(conn, alert_cfg, ts, f"device_down:{name}", bad=False,
                      need_cycles=1, firing_msg="", resolved_msg=f"{name} 已恢復")
        _update_state(conn, alert_cfg, ts, f"snmp_fail:{name}", bad=False,
                      need_cycles=1, firing_msg="",
                      resolved_msg=f"{name} SNMP 已恢復")

        for iface, _ in latest:
            rows = conn.execute(
                "SELECT ts, in_octets, out_octets, in_errors, out_errors, "
                "oper_status, speed_mbps FROM samples "
                "WHERE device=? AND interface=? ORDER BY ts DESC LIMIT 2",
                (name, iface)).fetchall()
            if not rows:
                continue
            cur = rows[0]

            _update_state(
                conn, alert_cfg, ts, f"interface_down:{name}/{iface}",
                bad=(cur[5] is not None and cur[5] != 1),
                need_cycles=alert_cfg["interface_down_cycles"],
                firing_msg=f"{name} {iface} 介面 down",
                resolved_msg=f"{name} {iface} 介面已 up")

            if len(rows) < 2:
                continue
            prev = rows[1]
            dt = cur[0] - prev[0]
            if dt <= 0:
                continue

            # 使用率（計數器繞回/重置時跳過這一輪）
            link = alert_cfg["link_mbps"].get(f"{name}/{iface}") or cur[6]
            util_bad = False
            util_pct = 0.0
            if link and None not in (cur[1], cur[2], prev[1], prev[2]) \
                    and cur[1] >= prev[1] and cur[2] >= prev[2]:
                in_bps = (cur[1] - prev[1]) * 8 / dt
                out_bps = (cur[2] - prev[2]) * 8 / dt
                util_pct = max(in_bps, out_bps) / (link * 1e6) * 100
                util_bad = util_pct >= alert_cfg["utilization_pct"]
            _update_state(
                conn, alert_cfg, ts, f"utilization:{name}/{iface}",
                bad=util_bad, need_cycles=alert_cfg["utilization_cycles"],
                firing_msg=(f"{name} {iface} 使用率 {util_pct:.0f}%"
                            f"（門檻 {alert_cfg['utilization_pct']}% / {link}Mbps）"),
                resolved_msg=f"{name} {iface} 使用率已降回正常")

            # 錯誤增量
            err_bad = False
            err_delta = 0
            if None not in (cur[3], cur[4], prev[3], prev[4]) \
                    and cur[3] >= prev[3] and cur[4] >= prev[4]:
                err_delta = (cur[3] - prev[3]) + (cur[4] - prev[4])
                err_bad = err_delta >= alert_cfg["error_delta"]
            _update_state(
                conn, alert_cfg, ts, f"errors:{name}/{iface}",
                bad=err_bad, need_cycles=1,
                firing_msg=f"{name} {iface} 錯誤暴增（本輪 +{err_delta}）",
                resolved_msg=f"{name} {iface} 錯誤已停止增加")

    conn.commit()


def recent_events(conn, limit=20):
    try:
        rows = conn.execute(
            "SELECT ts, kind, message FROM alert_events "
            "ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    except sqlite3.OperationalError:
        return []
    return [{"time": time.strftime("%m/%d %H:%M", time.localtime(ts)),
             "kind": kind, "message": message}
            for ts, kind, message in rows]
