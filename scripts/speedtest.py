#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""节点下载速度实测（吞吐量，不是延迟）+ 测速备注标注。

流程：
1. 读取 clash.yaml 的 proxies，起一个临时 mihomo（每个节点绑一个本地 socks listener）。
2. 先用 Clash API 测一次 generate_204 延迟（毫秒）。
3. 每个节点经自己的 socks listener 真实下载固定字节（Cloudflare __down；日常由 daily_update.sh 传 9MB × 2 轮 × 并发 3
   用于德国/美国快组，其他国家节点传 9MB × 2 轮 × 并发 5（每批 5 节点）），
   共跑各自轮数，按 (总耗时 - 首字节时间) 算 Mbps；429 限流自动等 2s 重试 1 次。
4. 打分（综合分 = 速度分 x 60% + 延迟分 x 40%）：
   - 速度分 = min(100, 均速 Mbps / 20 * 100)   （20Mbps 及以上满分）
   - 延迟分 = 4 个目标（Google / GitHub / X / 电报网页）TTFB 均值线性映射：
     500ms 及以下满分 100，2500ms 及以上 0 分；某目标全部失败按 3000ms 惩罚
   - 节点名前缀统一写成 「【速度 XM】」（X=多轮均速 Mbps，≥10 取整 / <10 保留一位小数；如 `【速度 19M】🇳🇱 荷兰 阿姆斯特丹 #4`）
   - 所有轮均无数据（超时/无响应）             -> 直接剔除，不写入正式版（--no-drop-timeout 可关闭）
   - 节点列表与各 proxy-groups 成员均按综合分从高到低排序
5. 默认把备注写回 clash.yaml：按 FlClash 参考模板 scripts/flclash_template.yaml 重新组装完整配置
   （端口/DNS/TUN/MITM/策略组属性与图标/rule-providers/分流与去广告 rules 来自模板），填入本轮实测节点
   （自动选择 / 地区组 / 手动选择 / 各服务选择组），保留动态「更新时间 YYYY-MM-DD HH:MM」展示组；空地区组整组移除。
   写盘前过 guard，节点连接参数不变；节点按综合分从高到低排序。--no-annotate 只测速不改文件。
6. 结果同时写 logs/speedtest-YYYY-MM-DD.json（本地日志，不上传）。
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "clash.yaml")
# 测速源（Master 2027-01-02 21:45 定）：Cloudflare Anycast 最贴近节点、优先；
# 被 challenge（403）/无数据/超时时按节点真实地区落就近 Hetzner（美 ash / 亚 sin / 欧 nbg1,hel1，Range 取 9MB），
# 最后 OVH（法国单点，支持 Range）兜底
SPEED_CF = "https://speed.cloudflare.com/__down?bytes={bytes}"
SPEED_OVH = "https://proof.ovh.net/files/10Mb.dat"
SPEED_OVH_MAX = 10485760
SPEED_ASIA_CC = {"JP", "KR", "TW", "HK", "SG", "MO", "PH", "TH", "VN", "MY", "ID", "IN", "AU", "NZ"}


HET_BASE = "https://{}-speed.hetzner.com/100MB.bin"


def ceiling_targets_for(cc):
    """节点出口就近的 2 个测速目标：[(label, url, use_range)]，吞吐取最高作为节点上限。"""
    cc = (cc or "").upper()
    if cc in {"US", "CA"}:
        return [("HET-ash", HET_BASE.format("ash"), True), ("HET-hil", HET_BASE.format("hil"), True)]
    if cc in SPEED_ASIA_CC:
        return [("HET-sin", HET_BASE.format("sin"), True), ("CF", SPEED_CF, False)]
    return [("HET-fsn1", HET_BASE.format("fsn1"), True), ("HET-hel1", HET_BASE.format("hel1"), True)]


DELAY_URL = "http://www.gstatic.com/generate_204"
# 综合评分：速度 60% + 延迟 40%（延迟 = Google / GitHub / X / 电报网页 4 个目标 TTFB 均值）
# --- v2 双分数口径（Master 2027-01-02 23:40 定） ---
# 1) 节点上限：出口就近测速站，每节点 2 个目标、4 流×8s 限时下载、取最高（扣 TTFB 等效预热）
# 2) 实际体验：Google/YouTube/GitHub/X TTFB + Cloudflare CDN 下载（403 单独标记，不计下载分）
W_CEILING, W_EXPERIENCE = 0.6, 0.4
W_EXP_LAT, W_EXP_DL = 0.6, 0.4
SPEED_FULL_MBPS = 200.0         # 节点上限 >=200Mbps 上限分满分
EXP_DL_FULL_MBPS = 20.0         # 体验下载 >=20Mbps 满分
SPEED_SECONDS = 8
SPEED_STREAMS = 4
SPEED_CHUNK = 100_000_000
FAST_TIER_MBPS = 25.0
W_SPEED, W_LATENCY = 0.6, 0.4   # 兼容旧字段
LAT_BEST_MS, LAT_WORST_MS = 500.0, 2500.0  # TTFB 500ms 满分、2500ms 0 分
LAT_FAIL_MS = 3000.0            # 某目标全部失败时的惩罚 TTFB
TARGETS = {
    "google": "https://www.google.com/generate_204",
    "youtube": "https://www.youtube.com/generate_204",
    "github": "https://github.com/robots.txt",
    "x": "https://x.com/robots.txt",
}
TARGET_TIMEOUT_S = 6
TARGET_REPEATS = 2
# 置顶的提示虚拟节点（不可用，仅作说明；固定排第一）：名字 = 配置生成时间（北京时间），手机上更新订阅即可看到
ADVISORY_LEGACY = "提示：免费节点，快慢不代表当前速度"
ADVISORY_PREFIX = "更新时间 "


def advisory_name(ts=None):
    ts = ts or datetime.now(timezone(timedelta(hours=8)))
    return ADVISORY_PREFIX + ts.strftime("%Y-%m-%d %H:%M")


def is_advisory(name):
    n = str(name or "")
    return n == ADVISORY_LEGACY or n.startswith(ADVISORY_PREFIX)
# 兼容旧后缀（emoji / 中文）
SUFFIXES = ("【还行】", "【快】", "【一般】", "【差】",
            "⚡", "🚶", "🐢", "🐌", "❌",
            "不可用", "低质量", "普通", "差", "快", "还行")


def load_local_env():
    path = os.path.join(ROOT, ".env.local")
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


def find_clash_bin(arg):
    cands = [arg] if arg else []
    if os.environ.get("CLASH_BIN"):
        cands.append(os.environ["CLASH_BIN"])
    cands += [os.path.join(ROOT, "mihomo"), shutil.which("mihomo"), shutil.which("clash")]
    for c in cands:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise RuntimeError("找不到 mihomo/clash 内核，用 --clash-bin 或 CLASH_BIN 指定")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def chunks(items, size):
    """按批切分，配合 --batch-size 控制单次 mihomo 的 listener/句柄数量。"""
    size = max(1, int(size))
    for i in range(0, len(items), size):
        yield items[i:i + size]


def alloc_ports(count):
    """一次同时占住再释放，保证返回的端口互不重复（Linux 上逐个 free_port 会拿到同一个端口导致 listener 重名）。"""
    socks = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
    finally:
        for s in socks:
            s.close()
    return ports


def start_mihomo(clash_bin, proxies, tmpdir):
    allocated = alloc_ports(len(proxies) + 1)
    api_port = allocated[0]
    listeners = []
    ports = {}
    for idx, p in enumerate(proxies):
        name = str(p["name"])
        port = allocated[idx + 1]
        ports[name] = port
        listeners.append({
            "name": f"sp-{idx + 1}-{port}",
            "type": "socks",
            "port": port,
            "udp": False,
            "listen": "127.0.0.1",
            "proxy": name,
        })
    cfg = {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{api_port}",
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
        "listeners": listeners,
    }
    cfg_path = os.path.join(tmpdir, "speed.yaml")
    with open(cfg_path, "w", encoding="utf8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False, width=4096)
    err_path = os.path.join(tmpdir, "mihomo.stderr")
    err_file = open(err_path, "wb")
    proc = subprocess.Popen(
        [clash_bin, "-d", tmpdir, "-f", cfg_path],
        stdout=err_file, stderr=subprocess.STDOUT,
    )
    api = f"http://127.0.0.1:{api_port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + 12
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with opener.open(api + "/version", timeout=1) as r:
                if r.status == 200:
                    return proc, api, ports
        except Exception:
            time.sleep(0.15)
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
    except Exception:
        pass
    err_file.close()
    err = ""
    try:
        with open(err_path, encoding="utf8", errors="ignore") as f:
            err = f.read()[-1500:]
    except Exception:
        pass
    rc = proc.poll()
    if not err.strip():
        err = f"(no output; rc={rc}; bin={clash_bin})"
    raise RuntimeError(f"mihomo 启动失败(rc={rc}): " + err.strip())


def measure_delay(api, name, timeout_ms=5000):
    q = urllib.parse.quote(name, safe="")
    url = f"{api}/proxies/{q}/delay?timeout={timeout_ms}&url={urllib.parse.quote(DELAY_URL, safe='')}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout_ms / 1000.0 + 1.5) as r:
            d = json.loads(r.read().decode("utf8", errors="ignore") or "{}").get("delay")
            if isinstance(d, (int, float)) and d > 0:
                return int(d)
    except Exception:
        pass
    return None


def measure_delay_retry(api, name, timeout_ms):
    """本机延迟预筛用：首次失败再试一次，避免抖动节点被误杀。"""
    d = measure_delay(api, name, timeout_ms)
    if d is None:
        d = measure_delay(api, name, timeout_ms)
    return d


def measure_download_window(port, url, seconds=SPEED_SECONDS, streams=SPEED_STREAMS, use_range=True):
    """v2 多流限时下载：streams 路并发、最长 seconds 秒（限时窗口测吞吐，不是等下载完）。
    有效时长 = 总耗时 - TTFB（TTFB 阶段无字节，等效丢弃首包/预热，不虚高）。
    返回 {ok, mbps, bytes, secs, code, note}；403 标注 'CF被拦(403)'。"""
    fmt = '{"http_code":%{http_code},"size":%{size_download},"time_total":%{time_total},"ttfb":%{time_starttransfer}}'

    nstreams = max(1, streams)

    def one(idx):
        if use_range:
            extra = ["-H", f"Range: bytes=0-{SPEED_CHUNK - 1}"]
            u = url
        else:
            extra = []
            u = url.format(bytes=SPEED_CHUNK) if "{bytes}" in url else url
        cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
               "--max-time", str(seconds), "--connect-timeout", "6",
               "-o", "/dev/null", "-w", fmt] + extra + [u]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 6)
            return json.loads(r.stdout.strip() or "{}")
        except Exception:
            return {}

    def ok_of(d):
        return int(d.get("http_code") or 0) in (200, 206) and int(d.get("size") or 0) > 0

    with ThreadPoolExecutor(max_workers=nstreams) as ex:
        datas = list(ex.map(one, range(nstreams)))
    # 失败流补测一次（节点并发连接限制/瞬时抖动），避免低估
    miss = [i for i, d in enumerate(datas) if not ok_of(d)]
    if miss and any(ok_of(d) for d in datas):
        with ThreadPoolExecutor(max_workers=len(miss)) as ex:
            again = list(ex.map(one, miss))
        for i, d in zip(miss, again):
            if ok_of(d):
                datas[i] = d
    codes = [int(d.get("http_code") or 0) for d in datas]
    okd = [d for d in datas if ok_of(d)]
    if not okd:
        code = max(codes) if codes else 0
        note = "CF被拦(403)" if code == 403 else f"http={code or '无响应'}"
        return {"ok": False, "mbps": 0.0, "bytes": 0, "secs": 0.0, "code": code, "note": note}
    total_bytes = sum(int(d.get("size") or 0) for d in okd)
    tmax = max(float(d.get("time_total") or 0) for d in okd)
    ttfb_min = min(float(d.get("ttfb") or 0) for d in okd)
    completed = sum(1 for d in okd if int(d.get("size") or 0) >= SPEED_CHUNK)
    full = len(okd) == nstreams and completed == len(okd)
    win = max(tmax - ttfb_min, 0.3)
    est_bytes = total_bytes * nstreams / len(okd)
    mbps = round(est_bytes * 8 / 1e6 / win, 2)
    note = "完成" if full else ("限时" if len(okd) == nstreams else f"流缺{nstreams - len(okd)}(按均值估)")
    return {"ok": True, "mbps": mbps, "bytes": total_bytes, "secs": round(tmax, 2),
            "code": 200 if 200 in codes else 206, "note": note}


def measure_delay_median(api, name, timeout_ms=1000, probes=3):
    """v2：generate_204 连测 probes 次，至少 2 次 ≤timeout_ms 才有效，返回中位数。"""
    vals = []
    for _ in range(max(1, probes)):
        d = measure_delay(api, name, timeout_ms)
        if d is not None:
            vals.append(d)
        time.sleep(0.15)
    if len(vals) < 2:
        return None
    vals.sort()
    return vals[len(vals) // 2] if vals[len(vals) // 2] <= timeout_ms else None


def build_group_map(doc, node_names):
    gmap = {}
    for g in doc.get("proxy-groups") or []:
        gname = str(g.get("name") or "")
        if gname in ("🚀 总出口", MAIN_GROUP_NAME, AUTO_GROUP_NAME):
            continue
        # 只从分区 url-test 组取初始归属；新模板的「🚀 手动选择」/服务选择组会列出全部节点，不能当归属依据
        if str(g.get("type") or "") != "url-test":
            continue
        cname = canonical_group_name(gname)
        for n in g.get("proxies") or []:
            if n in node_names and n not in gmap:
                gmap[n] = cname
    return gmap


# ===== 地区过滤规则（Master 2026-12-21 定） =====
# 从节点名识别 ISO 地区码（国旗 emoji 或中文名），用于按地区应用速度门槛
_FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
_REGION_CN = {
    "香港": "HK", "台湾": "TW", "日本": "JP", "新加坡": "SG", "韩国": "KR",
    "马来西亚": "MY", "泰国": "TH", "越南": "VN", "印尼": "ID", "菲律宾": "PH",
    "印度": "IN", "美国": "US", "加拿大": "CA",
}
_ASIA_CODES = {"KR", "MY", "TH", "VN", "ID", "PH", "IN"}
# 与 update.py 的 EU_CODES 保持一致（含 EEA/英国/巴尔干/东欧）
_EU_CODES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
    "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
    "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    "GB", "UK", "CH", "NO", "IS", "LI", "AD", "MC", "SM", "VA",
    "AL", "BA", "ME", "MK", "RS", "MD", "UA", "BY", "RU",
}
# 全局速度门槛（Master 2027-01-02 20:58 定）：均速 <MIN_SPEED_MBPS 一律删除；
# 全地区同标准，不按国家剔除，取消分组数量上限；最终按综合分只保留前 MAX_FINAL_NODES 个
MIN_SPEED_MBPS = 15.0
MAX_FINAL_NODES = 30
# 手机端兼容传输白名单（Master 2027-01-02 22:14 定）：xhttp 等新传输手机客户端可能不支持，一律剔除
ALLOWED_NETWORKS = {"", "tcp", "ws", "grpc", "h2", "http"}
# 多样性与地区配额（Master 2027-01-02 22:14 定）
MAX_PER_SUBNET, MAX_PER_SNI, MAX_PER_ASN = 1, 1, 2
REGION_QUOTAS = {"US": 15, "EU": 15, "OTHER": 5}
# 快组国家（Master 2026-12-22 定）：欧洲德国 + 美国（含加拿大，与现有美国节点组同口径）保持低并发高精度测速；
# 其他国家走高并发多轮，避免 300M 宽带竞争压低快节点读数。
FAST_COUNTRIES = {"DE", "US", "CA"}

# ===== 真实 IP 归属校正（Master 2026-12-21 定） =====
# 节点名里的国旗/地区是源方自标，经常把德国机房标成丹麦；本机解析 IP 真实归属后纠正命名与分组。
# 只对 IP 型 server 校正：域名型多为 CDN 前置（解析到 Cloudflare/国内中转 IP），A 记录 ≠ 出口 IP。
#
# ===== FlClash 完整格式输出（Master 2026-12-22 定，参考 hhh.yaml） =====
# 正式 clash.yaml 改按 Master 提供的 FlClash 参考配置生成：参考配置已清洗固化为 scripts/flclash_template.yaml，
# 保留其端口/DNS/TUN/MITM / 策略组骨架与图标 / rule-providers / 分流与去广告 rules；
# 测速脚本只负责把实测节点动态填进各策略组。旧的改名/剔除/地区规则/去重/综合分排序逻辑保持不变；
# 输入仍兼容云端旧格式 clash-pre.yaml 与历史 clash.yaml。
FLCLASH_TEMPLATE = os.path.join(ROOT, "scripts", "flclash_template.yaml")
MAIN_GROUP_NAME = "🚀 手动选择"
AUTO_GROUP_NAME = "♻️ 自动选择"
DIRECT_GROUP_NAME = "🎯 全球直连"
# 模板内的地区分区组（全地区节点一律纳入，不再按国家删除）
REGION_GROUPS_NEW = ["🇺🇸 美国节点", "🇪🇺 欧洲节点"]
OTHER_GROUP_NAME = "🌍 其他节点"
EXCLUDED_REGION_GROUPS = set()
# 旧版分区组名（云端 clash-pre.yaml / 历史 clash.yaml）→ 新模板分区组名
LEGACY_GROUP_ALIASES = {
    "🇪🇺 欧洲组": "🇪🇺 欧洲节点",
    "🇺🇸 美国组": "🇺🇸 美国节点",
}


def canonical_group_name(gname):
    """旧版分区组名统一成新模板组名。"""
    g = str(gname or "")
    return LEGACY_GROUP_ALIASES.get(g, g)


def load_flclash_template(path=None):
    """加载清洗后的 FlClash 参考模板（只读原料，不上传）；每次重新解析，避免修改全局缓存。"""
    p = path or FLCLASH_TEMPLATE
    with open(p, encoding="utf8") as f:
        doc = yaml.safe_load(f) or {}
    if not isinstance(doc, dict) or not isinstance(doc.get("proxy-groups"), list):
        raise RuntimeError(f"FlClash 模板无效（缺少 proxy-groups）: {p}")
    return doc
GEO_ME_CODES = {"AE", "SA", "QA", "KW", "BH", "OM", "YE", "JO", "LB", "SY",
                "IQ", "IR", "IL", "PS", "TR", "EG"}
GEO_COUNTRY_CN = {
    "AT": "奥地利", "BE": "比利时", "BG": "保加利亚", "HR": "克罗地亚", "CY": "塞浦路斯",
    "CZ": "捷克", "DK": "丹麦", "EE": "爱沙尼亚", "FI": "芬兰", "FR": "法国",
    "DE": "德国", "GR": "希腊", "HU": "匈牙利", "IE": "爱尔兰", "IT": "意大利",
    "LV": "拉脱维亚", "LT": "立陶宛", "LU": "卢森堡", "MT": "马耳他", "NL": "荷兰",
    "PL": "波兰", "PT": "葡萄牙", "RO": "罗马尼亚", "SK": "斯洛伐克", "SI": "斯洛文尼亚",
    "ES": "西班牙", "SE": "瑞典", "GB": "英国", "CH": "瑞士", "NO": "挪威",
    "IS": "冰岛", "LI": "列支敦士登", "AL": "阿尔巴尼亚", "BA": "波黑", "ME": "黑山",
    "MK": "北马其顿", "RS": "塞尔维亚", "MD": "摩尔多瓦", "UA": "乌克兰", "BY": "白俄罗斯",
    "RU": "俄罗斯", "CN": "中国", "HK": "香港", "TW": "台湾", "MO": "澳门", "JP": "日本",
    "KR": "韩国", "SG": "新加坡", "MY": "马来西亚", "TH": "泰国", "VN": "越南",
    "ID": "印度尼西亚", "PH": "菲律宾", "IN": "印度", "PK": "巴基斯坦", "KZ": "哈萨克斯坦",
    "AZ": "阿塞拜疆", "GE": "格鲁吉亚", "AM": "亚美尼亚", "US": "美国", "CA": "加拿大",
    "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "PE": "秘鲁", "AU": "澳大利亚", "NZ": "新西兰", "ZA": "南非", "NG": "尼日利亚",
    "KE": "肯尼亚", "EG": "埃及", "TR": "土耳其", "AE": "阿联酋", "SA": "沙特",
    "QA": "卡塔尔", "IL": "以色列", "IR": "伊朗", "IQ": "伊拉克", "LB": "黎巴嫩",
    "JO": "约旦", "KW": "科威特", "OM": "阿曼", "BH": "巴林", "YE": "也门",
}
GEO_CITY_CN = {
    "frankfurt am main": "法兰克福", "frankfurt": "法兰克福", "nuremberg": "纽伦堡",
    "munich": "慕尼黑", "berlin": "柏林", "amsterdam": "阿姆斯特丹", "haarlem": "哈勒姆",
    "london": "伦敦", "city of london": "伦敦", "paris": "巴黎", "milan": "米兰",
    "zurich": "苏黎世", "stockholm": "斯德哥尔摩", "warsaw": "华沙", "madrid": "马德里",
    "lisbon": "里斯本", "vienna": "维也纳", "brussels": "布鲁塞尔", "prague": "布拉格",
    "bucharest": "布加勒斯特", "helsinki": "赫尔辛基", "oslo": "奥斯陆",
    "copenhagen": "哥本哈根", "dublin": "都柏林", "athens": "雅典", "budapest": "布达佩斯",
    "sofia": "索菲亚", "kyiv": "基辅", "moscow": "莫斯科", "riga": "里加",
    "tallinn": "塔林", "vilnius": "维尔纽斯", "los angeles": "洛杉矶", "new york": "纽约",
    "seattle": "西雅图", "chicago": "芝加哥", "dallas": "达拉斯", "miami": "迈阿密",
    "washington": "华盛顿", "atlanta": "亚特兰大", "boston": "波士顿", "ashburn": "阿什本",
    "newark": "纽瓦克", "tokyo": "东京", "osaka": "大阪", "seoul": "首尔",
    "singapore": "新加坡", "hong kong": "香港", "taipei": "台北", "toronto": "多伦多",
    "vancouver": "温哥华", "montreal": "蒙特利尔", "reykjavik": "雷克雅未克",
    "san jose": "圣何塞", "san francisco": "旧金山", "santa clara": "圣克拉拉",
    "denver": "丹佛", "ottawa": "渥太华", "falkenstein": "法尔肯施泰因",
    "schorfheide": "绍尔夫海德", "gravelines": "格拉夫林", "belgrade": "贝尔格莱德",
    "limburg an der lahn": "兰河畔林堡", "astana": "阿斯塔纳", "chisinau": "基希讷乌",
    "hillsboro": "希尔斯伯勒", "istanbul": "伊斯坦布尔", "tehran": "德黑兰",
    "phoenix": "凤凰城", "houston": "休斯敦", "portland": "波特兰", "kansas city": "堪萨斯城",
    "las vegas": "拉斯维加斯", "salt lake city": "盐湖城", "philadelphia": "费城",
    "detroit": "底特律", "minneapolis": "明尼阿波利斯", "st louis": "圣路易斯",
    "charlotte": "夏洛特", "orlando": "奥兰多", "san diego": "圣迭戈", "austin": "奥斯汀",
    "tampa": "坦帕", "seoul": "首尔", "osaka": "大阪", "tokyo": "东京",
    "hong kong island": "香港", "taipei city": "台北", "kaohsiung": "高雄",
    "taichung": "台中",
}


def geo_group_of(code):
    """真实国家码 -> 新模板地区节点组名（US/CA 合并美国节点；SG 单独成组）。"""
    code = str(code or "").upper()
    if code == "HK":
        return "🇭🇰 香港节点"
    if code == "TW":
        return "🇹🇼 台湾节点"
    if code == "JP":
        return "🇯🇵 日本节点"
    if code == "SG":
        return "🇸🇬 新加坡节点"
    if code in ("US", "CA"):
        return "🇺🇸 美国节点"
    if code in _EU_CODES:
        return "🇪🇺 欧洲节点"
    return OTHER_GROUP_NAME


def _flag_emoji(code):
    code = str(code or "").upper()
    if len(code) == 2 and code.isalpha():
        return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code)
    return "🏳"


def geo_corrected_base(base, geo):
    """按真实归属纠正节点基础名（国旗 + 中文国名 + 城市）。
    返回 (new_base, claimed, real)；无需纠正时 new_base == base。"""
    cc = str((geo or {}).get("cc") or "").upper()
    if not cc:
        return base, "", ""
    claimed = region_code(base)
    if claimed == cc:
        return base, claimed, cc
    cn = GEO_COUNTRY_CN.get(cc) or cc
    city = GEO_CITY_CN.get(str(geo.get("city") or "").strip().lower(), "")
    new_base = f"{_flag_emoji(cc)} {cn}" + (f" {city}" if city else "")
    return new_base, claimed, cc


def region_code(name):
    """从节点名提取地区码：优先国旗 emoji，其次中文国名。"""
    nm = str(name or "")
    flags = _FLAG_RE.findall(nm)
    if flags:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in flags[0])
    for cn, code in _REGION_CN.items():
        if cn in nm:
            return code
    return ""


def is_fast_node(name, geo=None):
    """是否走快组测速（低并发/大字节）：优先真实归属 cc，域名型或归属缺失回退节点名。"""
    cc = str((geo or {}).get("cc") or "").upper()
    if not cc:
        cc = region_code(strip_tag(name))
    return cc in FAST_COUNTRIES


def region_action(name, avg):
    """返回 (action, reason)：drop=删除 / keep=保留。
    Master 2027-01-02 20:58 定：全局统一 15M 门槛，<15M 全删，不按国家/地区剔除。"""
    if avg is None or float(avg) < MIN_SPEED_MBPS:
        return "drop", "速度<15M"
    return "keep", "速度>=15M"


TAG_PREFIX_RE = re.compile(
    r"^(?:【(?:纯净\s*\d+|欺诈\s*\d+|\d+)】\s*)?(?:【(?:还行|一般|差|快|速度)(?:\s+\d+(?:\.\d+)?\s*[M兆])?】|【\d+(?:\.\d+)?\s*[M兆]】|速度\s+\d+(?:\.\d+)?\s*[M兆])\s*"
)
TAG_PREFIX_RE_PURITY_ONLY = re.compile(
    r"^【(?:纯净\s*\d+|欺诈\s*\d+|\d+)】\s*(?:【\d+(?:\.\d+)?\s*[M兆]】\s*)?"
)


def strip_tag(name):
    """去掉名字上的欺诈/速度标签：兼容纯净排行副本（【0】【22M】🇳🇱 荷兰 阿姆斯特丹 #4）、
    旧前缀（【还行】🇯🇵 日本）与旧标签/旧后缀（【快】、🇯🇵 日本 | JPN 【快】）。"""
    name = str(name or "").strip()
    m = TAG_PREFIX_RE_PURITY_ONLY.match(name)
    if m:
        name = name[m.end():]
    m = TAG_PREFIX_RE.match(name)
    if m:
        return name[m.end():]
    for t in SUFFIXES:
        if name.startswith(t):
            name = name[len(t):].lstrip()
            break
    for t in SUFFIXES:
        suf = " " + t
        if name.endswith(suf):
            name = name[:-len(suf)]
            break
    return name


def measure_target(port, url, timeout_s):
    """经节点 socks listener 请求目标 URL，返回 TTFB 毫秒；非 200/204 或失败返回 None。"""
    fmt = '{"code":%{http_code},"ttfb":%{time_starttransfer}}'
    cmd = [
        "curl", "-sL", "--socks5-hostname", f"127.0.0.1:{port}",
        "--max-time", str(timeout_s), "--connect-timeout", "6",
        "-o", "/dev/null", "-w", fmt, url,
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 4)
        d = json.loads(r.stdout.strip() or "{}")
        code = int(d.get("code") or 0)
        ttfb = float(d.get("ttfb") or 0)
        if code in (200, 204) and ttfb > 0:
            return round(ttfb * 1000.0)
    except Exception:
        pass
    return None


def _target_samples(port, url, repeats, timeout_s):
    vals = []
    for _ in range(max(1, repeats)):
        v = measure_target(port, url, timeout_s)
        if v is not None:
            vals.append(v)
    return vals


def measure_targets(port, repeats, timeout_s):
    """并发测 4 个目标的 TTFB（毫秒），每目标 repeats 次；返回 {目标: [成功样本ms...]}。"""
    out = {}
    with ThreadPoolExecutor(max_workers=len(TARGETS)) as ex:
        futs = {ex.submit(_target_samples, port, url, repeats, timeout_s): k for k, url in TARGETS.items()}
        for fut in as_completed(futs):
            out[futs[fut]] = fut.result()
    return out


def score_speed(mbps_avg):
    return max(0.0, min(100.0, float(mbps_avg or 0.0) / SPEED_FULL_MBPS * 100.0))


def score_latency(latency_ms):
    if latency_ms is None:
        return 0.0
    v = (LAT_WORST_MS - float(latency_ms)) / (LAT_WORST_MS - LAT_BEST_MS) * 100.0
    return max(0.0, min(100.0, v))


def composite_score(mbps_avg, latency_ms):
    return round(W_SPEED * score_speed(mbps_avg) + W_LATENCY * score_latency(latency_ms), 1)


def annotate_clash(path, avg_by_name, drop_names=None, score_by_name=None, geo_by_name=None, template_path=None):
    """改名（前缀「【速度 XM】」）、按综合分排序、剔除超时节点、地区规则筛选、同 server 去重；然后按 FlClash 参考模板
    （scripts/flclash_template.yaml，源自 hhh.yaml 清洗）重新组装 clash.yaml：填入 proxies / 自动选择 / 地区组 / 手动选择 /
    服务选择组，并保留动态更新时间展示组。不删保留节点、不改连接字段；写盘前过 guard。
    geo_by_name: {旧节点名: 真实归属 {cc, city, ...}}，有则按真实国家纠正国旗/国名/城市并重新归组。"""
    drop_names = set(drop_names or [])
    geo_by_name = geo_by_name or {}
    with open(path, encoding="utf8") as f:
        raw = f.read()
    doc = yaml.safe_load(raw) or {}
    proxies_all = doc.get("proxies") or []
    if not isinstance(proxies_all, list) or not proxies_all:
        raise RuntimeError("clash.yaml 没有 proxies")
    adv = advisory_name()
    # 幂等：先移除旧提示/旧时间虚拟节点，并剔除本轮判定超时的节点
    proxies = [
        p for p in proxies_all
        if not is_advisory(p.get("name")) and str(p.get("name") or "") not in drop_names
    ]
    if not proxies:
        raise RuntimeError("剔除超时节点后没有剩余节点，拒绝写入")
    dropped_present = sum(
        1 for p in proxies_all
        if not is_advisory(p.get("name")) and str(p.get("name") or "") in drop_names
    )

    old_names = [str(p.get("name") or "") for p in proxies]
    mapping = {}
    geo_fixed = {}          # 旧名 -> {claimed, real, city, as}
    # 第一遍：算出每个节点的理想新名（不做 #N 去重）
    ideal = {}
    for old in old_names:
        base = strip_tag(old)
        g = geo_by_name.get(old)
        if g:
            nb, claimed, real = geo_corrected_base(base, g)
            if nb != base:
                geo_fixed[old] = {"claimed": claimed, "real": real,
                                  "city": g.get("city") or "", "as": g.get("as") or ""}
                # 被纠正的节点去掉旧 #N 序号，交给编号逻辑按新名字统一排
                nb = re.sub(r"\s*#\d+$", "", nb)
            base = nb
        avg = float(avg_by_name.get(old, 0.0) or 0.0)
        tier = "快" if avg >= FAST_TIER_MBPS else "还行"
        speed_txt = f"{avg:.0f}" if avg >= 10 else f"{avg:.1f}"
        ideal[old] = f"【{tier} {speed_txt}M】{base}"
    # 第二遍：重名处理——唯一名优先占位；冲突组第一个拿干净名，其余按 #2/#3 递增，
    # 追加序号时跳过所有已占用的名字（含其他节点的唯一名），保证最终全局唯一。
    counts = {}
    for old in old_names:
        counts[ideal[old]] = counts.get(ideal[old], 0) + 1
    used_new = set()
    for old in old_names:
        if counts[ideal[old]] == 1:
            used_new.add(ideal[old])
            mapping[old] = ideal[old]
    for old in old_names:
        base_new = ideal[old]
        if counts[base_new] == 1:
            continue
        if base_new not in used_new:
            used_new.add(base_new)
            mapping[old] = base_new
            continue
        n = 2
        cand = f"{base_new} #{n}"
        while cand in used_new:
            n += 1
            cand = f"{base_new} #{n}"
        used_new.add(cand)
        mapping[old] = cand

    def sort_key(item):
        # 按综合分（速度60%+延迟40%）从高到低；同分按均速、名字稳定排序
        p, new, avg, sc = item
        return (-float(sc or 0), -float(avg or 0), new)

    items = []
    for p in proxies:
        old = str(p.get("name") or "")
        new = mapping[old]
        avg = avg_by_name.get(old, 0.0)
        sc = (score_by_name or {}).get(old, avg)
        p["name"] = new
        items.append((p, new, avg, sc))
    items.sort(key=sort_key)

    # 地区过滤（Master 2026-12-21 规则）：先按动作分类，再对 EU/US/CA 按均速降序取前 N（不足 N 全留）
    cap_limit = {"EU": 20, "US": 10, "CA": 10}
    cap_pool = {}
    region_kept = []
    region_drop_names = set()
    for it in items:
        p, new_name, avg, sc = it
        base = strip_tag(new_name)
        code = region_code(base)
        action, reason = region_action(base, avg)
        if action == "drop":
            region_drop_names.add(new_name)
            continue
        if action == "cap":
            gkey = "EU" if code in _EU_CODES else code
            cap_pool.setdefault(gkey, []).append(it)
            continue
        region_kept.append(it)
    for gkey, pool in cap_pool.items():
        # 配额选取按均速 Mbps 从高到低（同速按综合分、名字稳定排序）
        pool.sort(key=lambda it: (-float(it[2] or 0), -float(it[3] or 0), it[1]))
        limit = cap_limit.get(gkey, 999)
        region_kept.extend(pool[:limit])
        for it in pool[limit:]:
            region_drop_names.add(it[1])
    speed_drop_n = len(region_drop_names)
    if speed_drop_n:
        print(f"[INFO] 速度门槛剔除 {speed_drop_n} 个（全局统一 15M：<15M 全删）", flush=True)

    # 不按国家/地区剔除：所有满足速度门槛的节点一律纳入
    items = [it for it in items if it[1] not in region_drop_names]
    region_rule_n = len(region_drop_names)

    # 按 server IP 去重（Master 2026-12-21）：源把同一出口 IP 标成德国/英国/日本/未知地区等多个节点，
    # 同一出口只保留综合分最高的一个，避免重复出口占用正式版名额。域名型 server 同样按字符串去重。
    def _server_key(p):
        s = str(p.get("server") or "").strip().lower()
        return s or f"__noserver__{p.get('port')}_{p.get('name')}"

    best_idx = {}
    for i, it in enumerate(items):
        k = _server_key(it[0])
        sc = float(it[3] or 0)
        if k not in best_idx or sc > float(items[best_idx[k]][3] or 0):
            best_idx[k] = i
    dedup_drop_names = {it[1] for i, it in enumerate(items) if best_idx[_server_key(it[0])] != i}
    dedup_n = len(dedup_drop_names)
    if dedup_n:
        items = [it for i, it in enumerate(items) if best_idx[_server_key(it[0])] == i]
        region_drop_names |= dedup_drop_names
        print(f"[INFO] 按 server IP 去重 {dedup_n} 个（同一出口只留综合分最高节点）", flush=True)

    # 多样性与数量上限（Master 2027-01-02 22:14 定）：按综合分贪心选取，满足
    # /24 限 1、SNI/host 限 1、ASN 限 2、地区配额 EU≤15/US≤15/其他≤5，总数 ≤MAX_FINAL_NODES
    old_by_new = {v: k for k, v in mapping.items()}

    def diversity_keys(it):
        p, new_name, avg, sc = it
        g = geo_by_name.get(old_by_new.get(new_name, ""), {}) or {}
        srv = str(p.get("server") or "").strip().lower()
        ip = str(g.get("ip") or srv)
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            net = ".".join(ip.split(".")[:3]) + ".0/24"
        elif ":" in ip:
            net = ":".join(ip.split(":")[:4])
        else:
            net = ip
        sni = str(p.get("servername") or p.get("sni") or "").strip().lower()
        if not sni:
            wo = p.get("ws-opts") or {}
            hd = (wo.get("headers") or {}) if isinstance(wo, dict) else {}
            sni = str(hd.get("Host") or hd.get("host") or "").strip().lower()
        if not sni:
            sni = srv
        asn = (str(g.get("as") or "").split() or [""])[0].upper()
        tg = geo_group_of(region_code(strip_tag(new_name)))
        region = "US" if tg == "🇺🇸 美国节点" else "EU" if tg == "🇪🇺 欧洲节点" else "OTHER"
        return net, sni, asn, region

    picked, cut = [], []
    cnt_net, cnt_sni, cnt_asn = {}, {}, {}
    cnt_region = {"US": 0, "EU": 0, "OTHER": 0}
    for it in items:
        net, sni, asn, region = diversity_keys(it)
        if (len(picked) >= MAX_FINAL_NODES
                or cnt_net.get(net, 0) >= MAX_PER_SUBNET
                or cnt_sni.get(sni, 0) >= MAX_PER_SNI
                or (asn and cnt_asn.get(asn, 0) >= MAX_PER_ASN)
                or cnt_region[region] >= REGION_QUOTAS[region]):
            cut.append(it)
            continue
        picked.append(it)
        cnt_net[net] = cnt_net.get(net, 0) + 1
        cnt_sni[sni] = cnt_sni.get(sni, 0) + 1
        if asn:
            cnt_asn[asn] = cnt_asn.get(asn, 0) + 1
        cnt_region[region] += 1
    items = picked
    if cut:
        region_drop_names |= {it[1] for it in cut}
        print(f"[INFO] 多样性/上限截断 {len(cut)} 个（/24限{MAX_PER_SUBNET}、SNI限{MAX_PER_SNI}、ASN限{MAX_PER_ASN}、EU≤{REGION_QUOTAS['EU']}/US≤{REGION_QUOTAS['US']}/其他≤{REGION_QUOTAS['OTHER']}、总数≤{MAX_FINAL_NODES}）", flush=True)

    changed = sum(1 for old, new in mapping.items() if old != new)

    # ===== 按 FlClash 参考模板组装正式配置（Master 2026-12-22 定，参考 hhh.yaml） =====
    # 改名/超时剔除/地区规则/同 server 去重/综合分排序都已经在上面完成；这里只负责把实测结果填进模板骨架：
    #   proxies             = 全部保留节点（按综合分降序）
    #   ♻️ 自动选择          = 全部保留节点（按均速降序，沿用旧逻辑；url-test 由客户端自动选延迟最低）
    #   2 个地区 url-test 组（🇺🇸 美国节点 / 🇪🇺 欧洲节点）= 各自归属节点（按综合分降序）；某地区一个节点都没有则整组不输出，避免空组
    #   🚀 手动选择          = ♻️ 自动选择 → 存在的地区组 → 全部保留节点 → 更新时间展示组（select，store-selected 记住选择）
    #   9 个服务选择组       = 模板原有组引用顺序（手动/自动/直连/地区组）→ 全部保留节点 → 更新时间展示组
    #   🎯 全球直连          = 模板固定 DIRECT；更新时间展示组 = select(DIRECT)，组名每次生成刷新，放 proxy-groups 最末
    #   其余静态段（端口/DNS/TUN/MITM/rule-providers/分流与去广告 rules 等）原样来自模板
    template_doc = load_flclash_template(template_path)
    # 模板中非欧美的地区组整组剔除（含服务组对其引用），避免留下空组触发 selfcheck
    tpl_groups = [g for g in template_doc["proxy-groups"]
                  if not (isinstance(g, dict) and str(g.get("name")) in EXCLUDED_REGION_GROUPS)]
    tpl_by_name = {}
    for g in tpl_groups:
        if isinstance(g, dict) and g.get("name"):
            tpl_by_name[str(g["name"])] = g
    missing = [n for n in [MAIN_GROUP_NAME, AUTO_GROUP_NAME, DIRECT_GROUP_NAME, *REGION_GROUPS_NEW] if n not in tpl_by_name]
    if missing:
        raise RuntimeError(f"flclash_template.yaml 缺少策略组: {missing}")

    node_names_sorted = [it[1] for it in items]
    speed_order = sorted(items, key=lambda it: (-float(it[2] or 0), -float(it[3] or 0), it[1]))
    speed_names = [it[1] for it in speed_order]

    # 目标地区组：按「纠正后的最终节点名」里的国旗/中文地区判定（US/CA 合并美国节点组；EU 进欧洲节点组）
    region_members = {rn: [] for rn in REGION_GROUPS_NEW}
    for it in items:
        tg = geo_group_of(region_code(strip_tag(it[1])))
        if tg not in region_members:
            continue
        region_members[tg].append(it[1])
    available_regions = [rn for rn in REGION_GROUPS_NEW if region_members.get(rn)]
    empty_regions = [rn for rn in REGION_GROUPS_NEW if not region_members.get(rn)]
    kept_groups = {str(g.get("name") or "") for g in tpl_groups if isinstance(g, dict)}
    kept_groups -= set(empty_regions)
    kept_groups.add(adv)

    # 1) 自动选择 / 地区组：成员直接是节点名
    tpl_by_name[AUTO_GROUP_NAME]["proxies"] = list(speed_names)
    for rn in REGION_GROUPS_NEW:
        tpl_by_name[rn]["proxies"] = list(region_members.get(rn) or [])

    # 2) 🚀 手动选择：自动选择 → 存在的地区组 → 全部保留节点（综合分序）→ 更新时间展示组
    main_members = [AUTO_GROUP_NAME]
    tpl_by_name[MAIN_GROUP_NAME]["proxies"] = main_members + available_regions + node_names_sorted + [adv]

    # 3) 服务选择组：保留模板原有的「组引用」选项顺序并过滤掉不存在的地区组/旧时间组；旧节点名一律丢弃后填入本轮节点
    reference_ok = kept_groups | {"DIRECT", "REJECT"}
    for g in tpl_groups:
        if not isinstance(g, dict):
            continue
        gn = str(g.get("name") or "")
        if gn in (MAIN_GROUP_NAME, AUTO_GROUP_NAME, DIRECT_GROUP_NAME, *REGION_GROUPS_NEW):
            continue
        if str(g.get("type") or "") != "select":
            continue
        prefix = []
        for m in g.get("proxies") or []:
            ms = str(m)
            if is_advisory(ms):
                continue
            if ms in reference_ok and ms not in prefix:
                prefix.append(ms)
        g["proxies"] = prefix + node_names_sorted + [adv]

    # 4) 组装输出文档：保持模板顶层键顺序，proxies 插在 proxy-groups 之前；空地区组整组移除；更新时间展示组放最末
    final_groups = []
    for g in tpl_groups:
        if isinstance(g, dict) and str(g.get("name") or "") in empty_regions:
            continue
        final_groups.append(g)
    final_groups.append({"name": adv, "type": "select", "proxies": ["DIRECT"]})
    out_doc = {}
    inserted = False
    for k, v in template_doc.items():
        if k == "proxy-groups":
            out_doc["proxies"] = [it[0] for it in items]
            out_doc["proxy-groups"] = final_groups
            inserted = True
        elif k == "proxies":
            continue
        else:
            out_doc[k] = v
    if not inserted:
        raise RuntimeError("flclash_template.yaml 缺少 proxy-groups")

    # header：每次生成重写，仅保留更新时间（Master 2026-12-22 定）
    now_bj = datetime.now(timezone(timedelta(hours=8)))
    header = [
        f"# 更新时间: {now_bj.strftime('%Y-%m-%d %H:%M')}（北京时间）",
    ]

    body = yaml.safe_dump(out_doc, allow_unicode=True, sort_keys=False, width=4096)
    full_text = "\n".join(header) + "\n" + body

    # 写盘前敏感信息闸门
    try:
        import guard  # noqa: E402
        leak = guard.scan_clash_text(full_text, out_doc)
        if leak:
            raise RuntimeError(f"标注结果被 guard 拦截: {leak[:3]}")
    except ImportError:
        pass

    tmp = path + ".annot.tmp"
    with open(tmp, "w", encoding="utf8") as f:
        f.write(full_text)
    os.replace(tmp, path)
    inv = {new: old for old, new in mapping.items()}
    region_drop_old = {inv.get(n, n) for n in region_drop_names}
    return (changed, len(out_doc["proxies"]), dropped_present, region_drop_old, region_rule_n,
            dedup_n, geo_fixed)


def main():
    ap = argparse.ArgumentParser(description="mihomo 节点下载速度实测 + 备注标注")
    ap.add_argument("--config", default=CONFIG, help="clash.yaml 路径")
    ap.add_argument("--bytes", type=int, default=9_000_000, help="快组单节点单轮下载字节数（默认 9MB；Cloudflare __down 上限 <10MB，>=10000000 会 429）")
    ap.add_argument("--timeout", type=int, default=15, help="单节点单轮下载超时（秒，默认 15：15M 门槛下 9MB 只需 <5s）")
    ap.add_argument("--speed-seconds", type=int, default=SPEED_SECONDS, help="上限测速单目标限时秒数（默认 8）")
    ap.add_argument("--speed-streams", type=int, default=SPEED_STREAMS, help="上限测速每目标并发流数（默认 4）")
    ap.add_argument("--speed-batch-size", type=int, default=30, help="上限测速每批起 mihomo 的节点数（默认 30，节点间仍串行测）")
    ap.add_argument("--concurrency", type=int, default=3, help="快组(德国/美国)并发节点数（默认 3：实测单节点 <100M，300M 宽带下不压读数）")
    ap.add_argument("--other-concurrency", type=int, default=5, help="其他国家节点并发数（默认 5）")
    ap.add_argument("--other-rounds", type=int, default=2, help="其他国家节点测速轮数（默认 2）")
    ap.add_argument("--other-bytes", type=int, default=9_000_000, help="其他国家节点单轮下载字节数（默认 9MB，与快组同量，避免 4MB 未测出速度即结束）")
    ap.add_argument("--other-batch-size", type=int, default=5, help="其他国家节点每批节点数（默认 5，与并发 5 一致，实际并行 5）")
    ap.add_argument("--batch-size", type=int, default=120,
                    help="每批节点数（每批单独起一个 mihomo，控制同时打开的 listener/文件句柄数，默认 120）")
    ap.add_argument("--rounds", type=int, default=2, help="快组测速轮数（默认 2；全部轮次无数据才剔除）")
    ap.add_argument("--delay-workers", type=int, default=32, help="延迟测试并发")
    ap.add_argument("--no-prefilter", action="store_true", help="关闭本机延迟预筛（全部节点都做完整测速）")
    ap.add_argument("--prefilter-workers", type=int, default=64, help="本机延迟预筛并发（默认 64）")
    ap.add_argument("--prefilter-parallel-batches", type=int, default=0,
                    help="延迟预筛并行批数（0=按 fd 上限自动：≥2048 用 4、≥1024 用 2、否则 1；不改变节点延迟测量口径）")
    ap.add_argument("--prefilter-delay", type=int, default=1000, help="本机延迟预筛阈值毫秒（默认 1000，失败重试一次）")
    ap.add_argument("--prefilter-per-group", type=int, default=0, help="预筛后每组按本机延迟保留前 N（默认 0=不限，所有满足延迟门槛的节点全进入测速）")
    ap.add_argument("--target-repeats", type=int, default=TARGET_REPEATS, help="每个目标 TTFB 测几次（默认 2）")
    ap.add_argument("--target-timeout", type=int, default=TARGET_TIMEOUT_S, help="单次目标请求超时秒数（默认 6）")
    ap.add_argument("--target-concurrency", type=int, default=8, help="目标延迟并发节点数（默认 8）")
    ap.add_argument("--no-annotate", action="store_true", help="只测速并输出清单，不修改 clash.yaml")
    ap.add_argument("--no-geoip", action="store_true", help="关闭真实 IP 归属校正（默认对预筛存活节点做 ip-api 归属查询并纠正命名/分组）")
    ap.add_argument("--drop-timeout", action=argparse.BooleanOptionalAction, default=True,
                    help="剔除所有轮次下载均无数据（超时/无响应）的节点，默认开启；--no-drop-timeout 保留在文件里")
    ap.add_argument("--json", default="", help="结果 JSON 路径（默认 logs/speedtest-YYYY-MM-DD.json）")
    ap.add_argument("--verbose", action="store_true", help="打印全部节点综合分清单（默认只打印保留节点，避免刷屏）")
    ap.add_argument("--clash-bin", default="")
    args = ap.parse_args()
    load_local_env()
    # Cloudflare __down 单次上限：bytes >= 10,000,000 直接 429（Retry-After ~1300s），9999999 仍 200
    if args.bytes >= 10_000_000:
        print(f"[WARN] --bytes {args.bytes} 超过 Cloudflare __down 上限（>=10000000 会固定 429），已下调为 9999999", flush=True)
        args.bytes = 9_999_999

    with open(args.config, encoding="utf8") as f:
        doc = yaml.safe_load(f) or {}
    proxies = [p for p in (doc.get("proxies") or []) if not is_advisory(p.get("name"))]
    bad_ids = {id(p) for p in proxies if str(p.get("network") or "").strip().lower() not in ALLOWED_NETWORKS}
    if bad_ids:
        proxies = [p for p in proxies if id(p) not in bad_ids]
        print(f"[INFO] 兼容性过滤: 剔除 {len(bad_ids)} 个非常用传输节点（仅保留 {sorted(x for x in ALLOWED_NETWORKS if x)}）", flush=True)
    if not proxies:
        print("[FAIL] clash.yaml 没有可用 proxies")
        return 1
    names = [str(p["name"]) for p in proxies]
    gmap = build_group_map(doc, set(names))
    # 全地区输入：不按国家/地区预过滤，所有节点进入本机延迟预筛与测速
    names = [str(p["name"]) for p in proxies]
    print(f"[INFO] 全地区输入: {len(proxies)} 个节点（不按国家剔除）", flush=True)
    clash_bin = find_clash_bin(args.clash_bin)

    t_start = time.time()
    print(f"[INFO] v2 双分数口径 | 上限 {SPEED_STREAMS}流×{SPEED_SECONDS}s×2目标取高 | 门槛 {MIN_SPEED_MBPS:g}M", flush=True)
    proxy_by_name = {str(p["name"]): p for p in proxies}

    def run_with_batch_mihomo(batch_proxies, fn):
        """一批节点起一个临时 mihomo，返回 fn(api, ports) 的结果，用完立即关闭。"""
        with tempfile.TemporaryDirectory(prefix="mihomo-speed-") as tmpdir:
            proc, api, ports = start_mihomo(clash_bin, batch_proxies, tmpdir)
            try:
                return fn(api, ports)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()

    delay_batches = list(chunks(proxies, args.batch_size))
    n_parallel = args.prefilter_parallel_batches
    if n_parallel <= 0:
        try:
            import resource
            soft_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        except Exception:
            soft_nofile = 1024
        n_parallel = 4 if soft_nofile >= 2048 else (2 if soft_nofile >= 1024 else 1)
    n_parallel = max(1, min(n_parallel, len(delay_batches)))
    # 4 批并行时把每批探测并发调至 3/4（192 总并发），避免过高并发触发代理抖动；单/双批保持原 64
    batch_workers = max(8, args.prefilter_workers * 3 // 4) if n_parallel >= 4 else max(1, args.prefilter_workers)
    print(f"[INFO] 分 {len(delay_batches)} 批延迟预筛（每批≤{args.batch_size} 节点，并行 {n_parallel} 批，每批探测并发 {batch_workers}）", flush=True)
    delays = {}

    def probe_one_batch(item):
        bi, batch = item
        bnames = [str(p["name"]) for p in batch]

        def probe_delay(api, ports, bnames=bnames):
            out = {}
            with ThreadPoolExecutor(max_workers=max(1, batch_workers)) as ex:
                futs = {ex.submit(measure_delay_median, api, n, args.prefilter_delay, 3): n for n in bnames}
                for fut in as_completed(futs):
                    out[futs[fut]] = fut.result()
            return out

        res = run_with_batch_mihomo(batch, probe_delay)
        print(f"[INFO] 延迟批次 {bi}/{len(delay_batches)} 完成（{len(bnames)} 节点，累计 {time.time()-t_start:.0f}s）", flush=True)
        return res

    if n_parallel == 1:
        for item in enumerate(delay_batches, 1):
            delays.update(probe_one_batch(item))
    else:
        with ThreadPoolExecutor(max_workers=n_parallel) as ex:
            for res in ex.map(probe_one_batch, enumerate(delay_batches, 1)):
                delays.update(res)

    alive = [n for n in names if delays.get(n) is not None]
    if args.no_prefilter:
        kept_names = list(names)
        pre_dropped = set()
        print(f"[INFO] 本机延迟探测（未启用预筛）: 可达 {len(alive)} / {len(names)}", flush=True)
    else:
        buckets = OrderedDict()
        for n in alive:
            buckets.setdefault(gmap.get(n, "?"), []).append(n)
        kept_names = []
        for g, items in buckets.items():
            items.sort(key=lambda x: (delays.get(x) or 999999, x))
            if args.prefilter_per_group > 0:
                items = items[: args.prefilter_per_group]
            kept_names.extend(items)
        pre_dropped = set(names) - set(kept_names)
        print(
            f"[INFO] 本机延迟预筛(3 次取中位 ≤{args.prefilter_delay}ms): 存活 {len(alive)} / {len(names)} | "
            f"每组前 {args.prefilter_per_group or '不限'} -> 进入完整测速 {len(kept_names)} | 预筛剔除 {len(pre_dropped)}",
            flush=True,
        )

    # 真实 IP 归属校正（Master 2026-12-21 定）：只对预筛后进入完整测速的节点查（几十~两三百个），
    # 高并发批量查 ip-api（不落缓存，实测全量 ~1s，免费无 key 不耗积分）。
    geo_by_name = {}
    geo_stat = {}
    if not args.no_geoip:
        import geoip  # noqa: E402
        t_geo = time.time()
        geo_by_server, geo_stat = geoip.resolve_geo(
            [str(proxy_by_name[n].get("server") or "") for n in kept_names],
            log=lambda m: print(m, flush=True),
        )
        for n in kept_names:
            srv = str(proxy_by_name[n].get("server") or "").strip()
            g = geo_by_server.get(srv)
            if not g:
                continue
            # 域名型只对「名字标称与解析 IP 一致」的做校验记录，不做改名（CDN 前置，A 记录≠出口）
            if g.get("domain"):
                continue
            geo_by_name[n] = g
        fixed = 0
        for n in kept_names:
            g = geo_by_name.get(n)
            if not g:
                continue
            base = strip_tag(n)
            nb, claimed, real = geo_corrected_base(base, g)
            if nb != base:
                fixed += 1
                print(f"[GEO] 纠正: {base} -> {nb}（真实 {real} {g.get('city','')} | {str(g.get('as',''))[:32]}）", flush=True)
        print(
            f"[INFO] 真实归属校正: 节点 {geo_stat.get('servers',0)} | 查询 {geo_stat.get('queried',0)} | "
            f"域名解析 {geo_stat.get('domains_resolved',0)}/{geo_stat.get('domains',0)} | "
            f"纠正 {fixed} 个 | 耗时 {time.time()-t_geo:.1f}s",
            flush=True,
        )

    region_excluded = set()
    cc_by_name = {
        n: str((geo_by_name.get(n) or {}).get("cc") or region_code(strip_tag(n)) or "")
        for n in kept_names
    }

    # ===== v2 测速（Master 2027-01-02 23:40 定）：双分数 = 节点上限 + 实际体验 =====
    # 1) 节点上限：每节点 2 个出口就近目标、4 流×8s 限时下载、取最高；单节点串行避免多节点抢带宽
    ceil_by_name, speed_details = {}, {}
    t_speed = time.time()
    print(f"[INFO] 上限测速: 节点 {len(kept_names)} 个 | 每节点 2 个就近目标，{getattr(args, 'speed_streams', SPEED_STREAMS)} 流×{getattr(args, 'speed_seconds', SPEED_SECONDS)}s，取最高 | 单节点串行", flush=True)
    done_c = 0
    secs_opt = getattr(args, "speed_seconds", SPEED_SECONDS)
    streams_opt = getattr(args, "speed_streams", SPEED_STREAMS)
    sbatch = getattr(args, "speed_batch_size", 30)

    def ceiling_batch(api, ports, bnames):
        nonlocal done_c
        for n in bnames:
            best = 0.0
            det = []
            for label, url, use_range in ceiling_targets_for(cc_by_name.get(n, "")):
                res = measure_download_window(ports[n], url, seconds=secs_opt, streams=streams_opt, use_range=use_range)
                det.append({"target": label, **res})
                if res.get("ok") and res.get("mbps", 0) > best:
                    best = res["mbps"]
            ceil_by_name[n] = best
            speed_details[n] = det
            done_c += 1
            if done_c % 10 == 0 or done_c == len(kept_names):
                print(f"[INFO] 上限测速进度 {done_c}/{len(kept_names)} ({time.time()-t_speed:.0f}s)", flush=True)

    for bc in chunks(kept_names, sbatch):
        run_with_batch_mihomo([proxy_by_name[n] for n in bc],
                              lambda api, ports, bn=bc: ceiling_batch(api, ports, bn))

    # 2) 实际体验 TTFB：Google/YouTube/GitHub/X，全员测
    tgt = {n: {} for n in kept_names}
    print(f"[INFO] 体验延迟测速: {len(kept_names)} 节点 × {len(TARGETS)} 目标 × {args.target_repeats} 次", flush=True)
    done_t = 0

    def tgt_batch(api, ports, bnames):
        nonlocal done_t
        with ThreadPoolExecutor(max_workers=max(1, args.target_concurrency)) as ex:
            futs = {ex.submit(measure_targets, ports[n], args.target_repeats, args.target_timeout): n for n in bnames}
            for fut in as_completed(futs):
                n = futs[fut]
                tgt[n] = fut.result()
                done_t += 1
                if done_t % 20 == 0 or done_t == len(kept_names):
                    print(f"[INFO] 体验延迟进度 {done_t}/{len(kept_names)} ({time.time()-t_speed:.0f}s)", flush=True)

    for bc in chunks(kept_names, sbatch):
        run_with_batch_mihomo([proxy_by_name[n] for n in bc],
                              lambda api, ports, bn=bc: tgt_batch(api, ports, bn))

    # 3) 实际体验下载：Cloudflare Anycast，只对上限达标候选；403 单独标记、不计下载分
    exp_dl, cf_blocked = {}, {}
    cand_pre = [n for n in kept_names if ceil_by_name.get(n, 0.0) >= MIN_SPEED_MBPS]
    if cand_pre:
        print(f"[INFO] 体验下载(Cloudflare CDN): 候选 {len(cand_pre)} 个 | {streams_opt} 流×{secs_opt}s；403 单独标记", flush=True)

        def exp_batch(api, ports, bnames):
            for n in bnames:
                res = measure_download_window(ports[n], SPEED_CF, seconds=secs_opt, streams=streams_opt, use_range=False)
                if res.get("ok"):
                    exp_dl[n] = res["mbps"]
                    cf_blocked[n] = False
                else:
                    exp_dl[n] = None
                    cf_blocked[n] = ("403" in str(res.get("note") or ""))
                speed_details.setdefault(n, []).append({"target": "CF-体验", **res})

        for bc in chunks(cand_pre, sbatch):
            run_with_batch_mihomo([proxy_by_name[n] for n in bc],
                                  lambda api, ports, bn=bc: exp_batch(api, ports, bn))

    drop = set(pre_dropped) | set(region_excluded)
    if args.drop_timeout:
        slow = {n for n in kept_names if ceil_by_name.get(n, 0.0) < MIN_SPEED_MBPS}
        if slow:
            drop |= slow
            print(f"[INFO] 节点上限 <{MIN_SPEED_MBPS:g}M 剔除 {len(slow)} 个", flush=True)
        bad_targets = {n for n in kept_names if all(not (tgt.get(n, {}).get(k) or []) for k in TARGETS)}
        bad_targets -= drop
        if bad_targets:
            drop |= bad_targets
            print(f"[INFO] 4 目标 TTFB 全部失败剔除 {len(bad_targets)} 个", flush=True)
        cf_flagged = [n for n, v in cf_blocked.items() if v]
        if cf_flagged:
            print(f"[INFO] Cloudflare 体验下载被拦(403)标记 {len(cf_flagged)} 个（不计速度分）：{cf_flagged[:5]}", flush=True)
    else:
        drop = set(pre_dropped) | set(region_excluded)

    def final_group_label(n):
        """测速明细/README 用的最终分组名（新模板口径）：优先真实归属，其次纠正后的节点名，最后退回输入分组。"""
        g = geo_by_name.get(n)
        if g and g.get("cc"):
            return geo_group_of(g["cc"])
        code = region_code(strip_tag(n))
        if code:
            return geo_group_of(code)
        return gmap.get(n, "?")

    def exp_score_for(n, lat):
        lat_sc = score_latency(lat)
        dl = exp_dl.get(n)
        if dl is None:
            return round(lat_sc, 1)
        dl_sc = max(0.0, min(100.0, float(dl) / EXP_DL_FULL_MBPS * 100.0))
        return round(W_EXP_LAT * lat_sc + W_EXP_DL * dl_sc, 1)

    rows = []
    for n in names:
        ceil_m = float(ceil_by_name.get(n, 0.0))
        tg = tgt.get(n) or {}
        lat_parts = []
        for k in TARGETS:
            vals = [v for v in (tg.get(k) or []) if v]
            lat_parts.append(sum(vals) / len(vals) if vals else LAT_FAIL_MS)
        lat = round(sum(lat_parts) / len(lat_parts), 1) if lat_parts else None
        c_sc = round(score_speed(ceil_m), 1)
        e_sc = exp_score_for(n, lat)
        sc = round(W_CEILING * c_sc + W_EXPERIENCE * e_sc, 1)
        rows.append({
            "name": n,
            "group": final_group_label(n),
            "delay_ms": delays.get(n),
            "ceiling_mbps": ceil_m,
            "mbps_avg": ceil_m,
            "speed_details": speed_details.get(n, []),
            "targets": {k: (tg.get(k) or []) for k in TARGETS},
            "latency_ms": lat,
            "exp_download_mbps": exp_dl.get(n),
            "cf_blocked": bool(cf_blocked.get(n)),
            "ceiling_score": c_sc,
            "experience_score": e_sc,
            "speed_score": c_sc,
            "latency_score": round(score_latency(lat), 1),
            "score": sc,
            "geo": {k: geo_by_name[n].get(k) for k in ("cc", "city", "as", "ip")} if n in geo_by_name else None,
            "prefilter_dropped": n in pre_dropped,
            "dropped": n in drop,
        })
    rows.sort(key=lambda x: (-x["score"], -x["mbps_avg"], x["name"]))

    ok_cnt = sum(1 for r in rows if r["ceiling_mbps"] > 0)
    shown = rows if args.verbose else [r for r in rows if not r.get("dropped")]
    print(f"\n=== 综合分清单（上限60%+体验40%，高→低）{'（全部节点）' if args.verbose else f'（仅保留节点 {len(shown)} 个；全量见 JSON，--verbose 打印全部）'} ===")
    print(f"{'#':>2} {'综合':>5} {'上限Mbps':>8} {'体验':>5} {'上限分':>5} {'TTFB':>6}  节点")
    for i, r in enumerate(shown, 1):
        lat = "-" if r["latency_ms"] is None else f"{r['latency_ms']:.0f}"
        print(f"{i:>2} {r['score']:>5.1f} {r['ceiling_mbps']:>8.2f} {r['experience_score']:>5.1f} {r['ceiling_score']:>5.1f} {lat:>6}  {r['name']}")

    print("\n=== 分组汇总 ===")
    groups = OrderedDict()
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    for g, items_g in groups.items():
        sps = sorted((r["ceiling_mbps"] for r in items_g if r["ceiling_mbps"] > 0), reverse=True)
        if not sps:
            print(f"{g}: 全部失败（{len(items_g)}）")
            continue
        med = sps[len(sps) // 2]
        scores = [r["score"] for r in items_g if not r.get("dropped")]
        avg_sc = sum(scores) / len(scores) if scores else 0.0
        print(f"{g}: 节点 {len(items_g)} | 有上限数据 {len(sps)} | 中位 {med:.2f} | 最快 {sps[0]:.2f} | 平均综合分 {avg_sc:.1f}")

    alive_rows = [r for r in rows if not r.get("dropped")]
    print("\n=== 打分统计 ===")
    if alive_rows:
        scs = sorted(r["score"] for r in alive_rows)
        print(f"保留 {len(alive_rows)} | 综合分 最高 {scs[-1]:.1f} / 中位 {scs[len(scs)//2]:.1f} / 最低 {scs[0]:.1f} | 剔除 {len(drop)}")

    changed = None
    dropped_n = 0
    if not args.no_annotate:
        avg_by_name = {r["name"]: r["mbps_avg"] for r in rows if not r.get("dropped")}
        score_by_name = {r["name"]: r["score"] for r in rows if not r.get("dropped")}
        changed, total, dropped_n, region_drop_old, region_rule_n, dedup_n, geo_fixed = annotate_clash(args.config, avg_by_name, drop_names=drop, score_by_name=score_by_name, geo_by_name=geo_by_name)
        # 地区规则剔除的节点同步标记到结果 JSON/README，避免统计口径与正式配置不一致
        if region_drop_old:
            dropped_set = set(drop) | region_drop_old
            for r in rows:
                if r["name"] in region_drop_old:
                    r["dropped"] = True
            drop = dropped_set
        print(f"\n[ANNOTATE] clash.yaml 已更新: 改名 {changed} / 正式版总节点 {total}（FlClash 完整格式，全地区+1个更新时间展示组）/ 剔除超时 {dropped_n} / 速度门槛剔除 {region_rule_n} / 按IP去重 {dedup_n} / 归属纠正 {len(geo_fixed)}，已按综合分排序")

    json_path = args.json or os.path.join(ROOT, "logs", f"speedtest-{datetime.now().strftime('%Y-%m-%d')}.json")
    try:
        os.makedirs(os.path.dirname(json_path), exist_ok=True)
        with open(json_path, "w", encoding="utf8") as f:
            json.dump({"time": datetime.now().isoformat(timespec="seconds"),
                       "weights": {"ceiling": W_CEILING, "experience": W_EXPERIENCE,
                                   "exp_lat": W_EXP_LAT, "exp_dl": W_EXP_DL,
                                   "speed": W_SPEED, "latency": W_LATENCY},
                       "targets": list(TARGETS),
                       "prefilter": {"enabled": not args.no_prefilter, "delay_ms": args.prefilter_delay,
                                     "per_group": args.prefilter_per_group, "dropped": len(pre_dropped),
                                     "probes": 3, "method": "median"},
                       "geoip": {"enabled": not args.no_geoip, **geo_stat},
                       "speed_profile": {
                           "speed_seconds": secs_opt, "streams": streams_opt,
                           "full_mbps": SPEED_FULL_MBPS, "exp_dl_full_mbps": EXP_DL_FULL_MBPS,
                           "min_mbps": MIN_SPEED_MBPS, "tier_fast_mbps": FAST_TIER_MBPS,
                       },
                       "dropped": len(drop), "nodes": rows}, f, ensure_ascii=False, indent=2)
        print(f"[INFO] 明细已写入 {os.path.relpath(json_path, ROOT)}")
    except Exception as exc:
        print(f"[WARN] 写 JSON 失败: {exc}")

    kept = len(rows) - len(drop)
    avg_score = (sum(r["score"] for r in rows if not r.get("dropped")) / kept) if kept else 0.0
    print(f"\n[SUMMARY] total={len(rows)} ok={ok_cnt} fail={len(rows)-ok_cnt} dropped={len(drop)} "
          f"kept={kept} avg_score={avg_score:.1f} elapsed={time.time()-t_start:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
