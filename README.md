# Muse 流量監控系統

用 SNMPv2c（唯讀）收集網路設備、Server、Storage、PC 的介面流量計數器，
存入 SQLite，產出 HTML 報表（趨勢圖、平均/尖峰/P95、總流量、錯誤數、可用率）
與 CSV 明細。純 Python 標準函式庫，不需安裝任何套件。

## 架構

```
設備 (SNMP 161/UDP) ──> collector.py ──> traffic.db (SQLite) ──> report.py ──> HTML / CSV 報表
FortiGate / Switch        每 60 秒輪詢        歷史計數器              日報 / 週報
Server / Storage / PC
```

- `snmp_client.py`：極簡 SNMPv2c GET / GETNEXT 客戶端（唯讀，無 SET）
- `collector.py`：收集器，支援 SNMP 與 Linux 本機 `/proc/net/dev`
- `report.py`：報表產生器，處理計數器重置（設備重開機自動略過該區間）

## 快速試跑（示範資料）

```bash
cd traffic-monitor
python3 collector.py --demo
python3 report.py --hours 24
# 開啟 reports/report.html
```

## 接真實設備

1. 在設備上啟用 SNMPv2c 唯讀，並限制只允許監控主機 IP 查詢：
   - FortiGate：System > SNMP，新增 community，設定 trusted host 為監控主機；
     介面上也要開啟 SNMP 存取（Network > Interfaces > Administrative Access 勾 SNMP）
   - Switch：`snmp-server community <字串> RO <ACL>`
   - Windows Server / PC：安裝「SNMP 服務」功能，服務內容設定 community 唯讀
     與接受主機清單
   - Linux：安裝 net-snmp，`snmpd.conf` 設定 `rocommunity`
   - NAS / Storage：控制台的 SNMP 設定頁啟用 v2c
2. 複製 `config.example.json` 為 `config.json`，改設備名稱、IP、類型；
   `interfaces` 可指定只監控特定介面，不寫就是全部。
3. Community 不要寫進設定檔，用環境變數：

```bash
export SNMP_COMMUNITY='你的唯讀community'
python3 collector.py --config config.json --once    # 先測一次
python3 collector.py --config config.json --loop 60 # 正式每分鐘收集
```

4. 排程產報表（cron 範例，每天 08:00 產日報）：

```cron
0 8 * * * cd /path/traffic-monitor && python3 report.py --hours 24 --out reports/daily-$(date +\%F).html
```

收集器常駐可用 systemd service 或 `nohup ... --loop 60 &`。

## 報表內容

| 欄位 | 說明 |
|---|---|
| In/Out 平均、尖峰、P95 | 期間內流量率；P95 是業界計費與容量規劃常用指標 |
| In/Out 總量 | 期間累計傳輸量 |
| 錯誤 | 介面 error 計數增量，異常升高代表線材/雙工/設備問題 |
| P95 使用率 | P95 流量 / 介面速度，>80% 紅底警示，該考慮擴充 |
| 可用率 | 收集成功比例（SNMP 無回應時另以 ping 判斷存活） |

## 安全注意

- SNMPv2c community 是明文傳輸：務必用唯讀、限制來源 IP、不要用 `public`、
  不要跨不可信網路。需要加密請改 SNMPv3（本版未實作，列入後續）。
- 收集器只有讀取能力，程式內沒有 SNMP SET，不會改動設備設定。

## 後續可擴充

- SNMPv3（authPriv）、介面狀態變更告警（LINE/Email）、
  廠商私有 OID（Storage IOPS、Server CPU/RAM/溫度）、
  Web 儀表板即時圖、月報 PDF 自動寄送

## 告警通知（alerter.py）

collector 每輪收集完自動檢查，規則：設備斷線（SNMP+ping 皆無回應）、
SNMP 無回應但 ping 通、介面 down、使用率連續超標、錯誤暴增。
連續 N 輪才觸發避免誤報，active 期間不重複通知，恢復時再通知一次；
事件同時寫入 `alert_events` 表，儀表板上方「告警事件」卡直接顯示。

設定在 `config.json` 的 `alerts` 區塊（範例見 config.example.json）：
門檻、連續輪數、cooldown 都可調；`link_mbps` 可覆寫線路速率
（例如 wan1 介面報 1000Mbps 但實際線路 300M，使用率才算得準）。

通知管道三選一或並用，密碼/token 一律走環境變數（放 /etc/traffic-monitor.env）：
- `email`：SMTP（Gmail 需用應用程式密碼），`password_env` 指定變數名
- `telegram`：BotFather 建 bot 後填 `chat_id`，token 放 `token_env` 變數
- `webhook`：POST JSON `{"text": ...}`，Slack/Discord 相容
- 都不設定：只寫 journal，先用這個驗證規則再接管道
