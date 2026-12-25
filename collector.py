#!/usr/bin/env python3
"""Muse 流量監控 - 收集器

支援對象（只要開 SNMPv2c 唯讀即可）：
  network  路由器 / 交換器 / 防火牆（FortiGate 等）
  server   Windows / Linux Server（啟用 SNMP 服務）
  storage  NAS / SAN / Storage（多數內建 SNMP）
  pc       PC（Windows 啟用 SNMP 服務，或 Linux 本機模式）

用法：
  python3 collector.py --config config.json --once     # 收集一次
  python3 collector.py --config config.json --loop 60  # 每 60 秒收集
  python3 collector.py --demo                          # 產生示範資料
"""
import argparse
import json
import os
import platform
import random
import sqlite3
import subprocess
import sys
import time

from alerter import check_alerts
from snmp_client import SNMPv2c, SNMPError

# MIB-II interface table OIDs
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"        # ifDescr
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"  # 1=up 2=down
OID_IF_IN_ERRORS = "1.3.6.1.2.1.2.2.1.14"
OID_IF_OUT_ERRORS = "1.3.6.1.2.1.2.2.1.20"
OID_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"       # ifName (preferred)
OID_IF_HC_IN = "1.3.6.1.2.1.31.1.1.1.6"      # ifHCInOctets (64-bit)
OID_IF_HC_OUT = "1.3.6.1.2.1.31.1.1.1.10"    # ifHCOutOctets (64-bit)
OID_IF_HIGH_SPEED = "1.3.6.1.2.1.31.1.1.1.15"  # Mbps
OID_IF_IN_OCTETS = "1.3.6.1.2.1.2.2.1.10"   # 32-bit fallback (Windows)
OID_IF_OUT_OCTETS = "1.3.6.1.2.1.2.2.1.16"
OID_IF_SPEED = "1.3.6.1.2.1.2.2.1.5"        # bps


def init_db(path):
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS samples (
            ts INTEGER NOT NULL,
            device TEXT NOT NULL,
            device_type TEXT NOT NULL,
            interface TEXT NOT NULL,
            in_octets INTEGER,
            out_octets INTEGER,
            in_errors INTEGER,
            out_errors INTEGER,
            oper_status INTEGER,
            speed_mbps INTEGER,
            reachable INTEGER NOT NULL DEFAULT 1
        )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_samples "
                 "ON samples(device, interface, ts)")
    conn.commit()
    return conn


def ping_ok(host, timeout=2):
    flag = "-n" if platform.system() == "Windows" else "-c"
    wait = "-w" if platform.system() == "Windows" else "-W"
    wait_val = str(timeout * 1000) if platform.system() == "Windows" else str(timeout)
    try:
        result = subprocess.run(
            ["ping", flag, "1", wait, wait_val, host],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 2)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _index_map(rows):
    """[(oid, value)] -> {ifIndex: value}"""
    return {oid.rsplit(".", 1)[-1]: value for oid, value in rows}


def collect_snmp(device, ts):
    community = os.environ.get(device.get("community_env", ""), "") \
        or device.get("community", "public")
    client = SNMPv2c(device["host"], community,
                     port=device.get("port", 161),
                     timeout=device.get("timeout", 3.0))
    names = _index_map(client.walk(OID_IF_NAME)) or \
        _index_map(client.walk(OID_IF_DESCR))
    hc_in = _index_map(client.walk(OID_IF_HC_IN))
    hc_out = _index_map(client.walk(OID_IF_HC_OUT))
    in_err = _index_map(client.walk(OID_IF_IN_ERRORS))
    out_err = _index_map(client.walk(OID_IF_OUT_ERRORS))
    oper = _index_map(client.walk(OID_IF_OPER_STATUS))
    speed = _index_map(client.walk(OID_IF_HIGH_SPEED))
    if not hc_in and not hc_out:
        # Windows SNMP agent has no ifXTable; fall back to 32-bit counters.
        # At 1 Gbps they wrap in ~34s at line rate; report.py skips wraps.
        hc_in = _index_map(client.walk(OID_IF_IN_OCTETS))
        hc_out = _index_map(client.walk(OID_IF_OUT_OCTETS))
        speed = {k: (v // 1_000_000 if isinstance(v, int) else v)
                 for k, v in _index_map(client.walk(OID_IF_SPEED)).items()}

    wanted = device.get("interfaces")  # optional allow-list of names
    rows = []
    for idx, name in names.items():
        if wanted and name not in wanted:
            continue
        if idx not in hc_in and idx not in hc_out:
            continue
        rows.append((ts, device["name"], device.get("type", "network"),
                     str(name), hc_in.get(idx), hc_out.get(idx),
                     in_err.get(idx), out_err.get(idx),
                     oper.get(idx), speed.get(idx), 1))
    return rows


def collect_local_linux(device, ts):
    """本機 Linux /proc/net/dev，不需 SNMP（適合 server / PC 本機）。"""
    rows = []
    with open("/proc/net/dev", encoding="utf-8") as fh:
        lines = fh.readlines()[2:]
    for line in lines:
        name, _, rest = line.partition(":")
        name = name.strip()
        if name == "lo":
            continue
        fields = rest.split()
        rows.append((ts, device["name"], device.get("type", "server"),
                     name, int(fields[0]), int(fields[8]),
                     int(fields[2]), int(fields[10]), 1, None, 1))
    return rows


def collect_once(config, conn):
    ts = int(time.time())
    total = 0
    for device in config["devices"]:
        try:
            if device.get("method") == "local":
                rows = collect_local_linux(device, ts)
            else:
                rows = collect_snmp(device, ts)
            conn.executemany("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
            total += len(rows)
            print(f"[{device['name']}] ok, {len(rows)} interfaces")
        except (SNMPError, OSError) as exc:
            reachable = 1 if ping_ok(device["host"]) else 0
            conn.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                         (ts, device["name"], device.get("type", "network"),
                          "(unreachable)", None, None, None, None,
                          None, None, reachable))
            print(f"[{device['name']}] FAILED: {exc} (ping={'ok' if reachable else 'down'})",
                  file=sys.stderr)
    conn.commit()
    try:  # 告警失敗不能拖垮收集
        check_alerts(conn, config, ts)
    except Exception as exc:  # noqa: BLE001
        print(f"[alert] check failed: {exc}", file=sys.stderr)
    return total


def demo_data(conn):
    """24 小時示範資料：防火牆、交換器、Server、Storage、PC 各一台。"""
    rng = random.Random(42)
    now = int(time.time())
    start = now - 24 * 3600
    devices = [
        ("FortiGate-60E", "network", "wan1", 300, 90e6, 70e6),
        ("Core-Switch", "network", "Gi1/0/1", 1000, 420e6, 380e6),
        ("WinServer-AD", "server", "Ethernet0", 1000, 60e6, 45e6),
        ("NAS-Storage", "storage", "bond0", 2000, 700e6, 650e6),
        ("PC-Office", "pc", "Ethernet", 1000, 25e6, 8e6),
    ]
    rows = []
    for name, dtype, iface, speed, base_in, base_out in devices:
        in_oct = rng.randint(10**10, 10**11)
        out_oct = rng.randint(10**10, 10**11)
        errors = rng.randint(0, 50)
        for step in range(0, 24 * 60, 5):  # every 5 minutes
            ts = start + step * 60
            hour = time.localtime(ts).tm_hour
            day_factor = 1.0 if 9 <= hour <= 18 else 0.25
            in_rate = base_in * day_factor * rng.uniform(0.5, 1.5)
            out_rate = base_out * day_factor * rng.uniform(0.5, 1.5)
            in_oct += int(in_rate / 8 * 300)
            out_oct += int(out_rate / 8 * 300)
            if rng.random() < 0.01:
                errors += rng.randint(1, 5)
            rows.append((ts, name, dtype, iface, in_oct, out_oct,
                         errors, errors // 2, 1, speed, 1))
    conn.executemany("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    print(f"demo: inserted {len(rows)} samples")


def main():
    parser = argparse.ArgumentParser(description="Muse 流量監控收集器")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--db", default="traffic.db")
    parser.add_argument("--once", action="store_true", help="收集一次")
    parser.add_argument("--loop", type=int, metavar="SECONDS", help="循環收集間隔秒數")
    parser.add_argument("--demo", action="store_true", help="產生 24 小時示範資料")
    args = parser.parse_args()

    conn = init_db(args.db)
    if args.demo:
        demo_data(conn)
        return
    with open(args.config, encoding="utf-8") as fh:
        config = json.load(fh)
    if args.loop:
        while True:
            try:  # reload config each cycle so GUI-added devices take effect
                with open(args.config, encoding="utf-8") as fh:
                    config = json.load(fh)
            except (OSError, ValueError) as exc:
                print(f"config reload failed, keeping previous: {exc}",
                      file=sys.stderr)
            collect_once(config, conn)
            time.sleep(args.loop)
    else:
        collect_once(config, conn)


if __name__ == "__main__":
    main()
