#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""节点下载速度实测（吞吐量，不是延迟）+ 测速备注标注。

流程：
1. 读取 clash.yaml 的 proxies，起一个临时 mihomo（每个节点绑一个本地 socks listener）。
2. 先用 Clash API 测一次 generate_204 延迟（毫秒）。
3. 每个节点经自己的 socks listener 真实下载固定字节（默认 4MB，Cloudflare __down），
   共跑 --rounds 轮（默认 3 轮），按 (总耗时 - 首字节时间) 算 Mbps。
4. 打分（综合分 = 速度分 x 60% + 延迟分 x 40%）：
   - 速度分 = min(100, 均速 Mbps / 20 * 100)   （20Mbps 及以上满分）
   - 延迟分 = 4 个目标（Google / GitHub / X / 电报网页）TTFB 均值线性映射：
     500ms 及以下满分 100，2500ms 及以上 0 分；某目标全部失败按 3000ms 惩罚
   - 节点名前缀统一写成 「【速度 XM】」（X=三轮均速 Mbps，≥10 取整 / <10 保留一位小数；如 `【速度 19M】🇳🇱 荷兰 阿姆斯特丹 #4`）
   - 所有轮均无数据（超时/无响应）             -> 直接剔除，不写入正式版（--no-drop-timeout 可关闭）
   - 节点列表与各 proxy-groups 成员均按综合分从高到低排序
5. 默认把备注写回 clash.yaml（节点名与 proxy-groups 里的引用同步改，超时节点移除，全空的分区组一并移除），
   写盘前过 guard，连接参数不变；节点与分组按综合分从高到低排序。--no-annotate 只测速不改文件。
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
SPEED_URL = "https://speed.cloudflare.com/__down?bytes={bytes}"
DELAY_URL = "http://www.gstatic.com/generate_204"
# 综合评分：速度 60% + 延迟 40%（延迟 = Google / GitHub / X / 电报网页 4 个目标 TTFB 均值）
W_SPEED, W_LATENCY = 0.6, 0.4
SPEED_FULL_MBPS = 20.0          # 均速 >= 20Mbps 速度分满分
LAT_BEST_MS, LAT_WORST_MS = 500.0, 2500.0  # TTFB 500ms 满分、2500ms 0 分
LAT_FAIL_MS = 3000.0            # 某目标全部失败时的惩罚 TTFB
TARGETS = {
    "google": "https://www.google.com/generate_204",
    "github": "https://github.com/robots.txt",
    "x": "https://x.com/robots.txt",
    "telegram": "https://web.telegram.org/",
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


def measure_speed(port, name, nbytes, timeout_s):
    url = SPEED_URL.format(bytes=nbytes)
    fmt = '{"http_code":%{http_code},"size":%{size_download},"time_total":%{time_total},"ttfb":%{time_starttransfer}}'
    cmd = [
        "curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
        "--max-time", str(timeout_s), "--connect-timeout", "8",
        "-o", "/dev/null", "-w", fmt, url,
    ]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 6)
        rc = r.returncode
        try:
            data = json.loads(r.stdout.strip() or "{}")
        except Exception:
            data = {}
        code = int(data.get("http_code") or 0)
        size = int(data.get("size") or 0)
        total = float(data.get("time_total") or 0)
        ttfb = float(data.get("ttfb") or 0)
        if size <= 0 or total <= 0:
            return name, {"ok": False, "mbps": 0.0, "size": size, "secs": round(time.time() - t0, 2),
                          "note": f"无数据 rc={rc} http={code}"}
        if code != 200:
            return name, {"ok": False, "mbps": 0.0, "size": size, "secs": round(total, 2),
                          "note": f"http={code}"}
        win = total - ttfb
        if win <= 0.05:
            win = total
        mbps = size * 8 / 1e6 / win
        partial = rc == 28 or size < nbytes
        note = "部分(超时)" if partial else ""
        return name, {"ok": True, "mbps": round(mbps, 2), "size": size,
                      "secs": round(total, 2), "note": note, "code": code}
    except subprocess.TimeoutExpired:
        return name, {"ok": False, "mbps": 0.0, "size": 0, "secs": round(time.time() - t0, 2), "note": "进程超时"}
    except Exception as exc:
        return name, {"ok": False, "mbps": 0.0, "size": 0, "secs": round(time.time() - t0, 2), "note": str(exc)[:60]}


def build_group_map(doc, node_names):
    gmap = {}
    for g in doc.get("proxy-groups") or []:
        gname = g.get("name") or ""
        if gname == "🚀 总出口":
            continue
        for n in g.get("proxies") or []:
            if n in node_names and n not in gmap:
                gmap[n] = gname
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
# 港台日：全部保留，不设速度门槛（只剔 0M/无数据）；新加坡 >=10M 才留；其他亚洲国家直接删
_KEEP_SLOW_ASIA = {"HK", "TW", "JP"}
# 0M/无速度判定阈值（显示会四舍五入成 0.0M 的视为 0M）
ZERO_MBPS = 0.05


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


def region_action(name, avg):
    """返回 (action, reason)：drop=删除 / keep=保留 / cap=参与地区数量上限（按速度排序选取）。
    0M/无速度一律删除；港台日全部保留不设门槛；SG >=10M；其他亚洲国家删；
    欧洲 >=15M 且按速度取前 20；美加不设速度兜底、按速度取前 10（不足 10 全留）；其他 >=10M。"""
    code = region_code(name)
    # 0M / 无速度：一律删除，东亚核心区也不留（小水管是低速，不是 0M）
    if avg is None or float(avg) < ZERO_MBPS:
        return "drop", "0M/无速度"
    if code in _KEEP_SLOW_ASIA:
        return "keep", "港台日全部保留"
    if code == "SG":
        return ("keep", "新加坡 >=10M") if avg >= 10 else ("drop", "新加坡 <10M")
    if code in _ASIA_CODES:
        return "drop", "其他亚洲国家"
    if code in _EU_CODES:
        return ("cap", "欧洲 >=15M 前20") if avg >= 15 else ("drop", "欧洲 <15M")
    if code in {"US", "CA"}:
        return "cap", "美加按速度前10"
    return ("keep", "其他 >=10M") if avg >= 10 else ("drop", "其他 <10M")


TAG_PREFIX_RE = re.compile(
    r"^(?:【(?:还行|一般|差|快|速度)(?:\s+\d+(?:\.\d+)?\s*[M兆])?】|速度\s+\d+(?:\.\d+)?\s*[M兆])\s*"
)


def strip_tag(name):
    """去掉名字上的速度标签：兼容新格式（【还行 16.9M】🇳🇱 荷兰 阿姆斯特丹 #4）、
    旧前缀（【还行】🇯🇵 日本）与旧标签/旧后缀（【快】、🇯🇵 日本 | JPN 【快】）。"""
    name = str(name or "").strip()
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


def annotate_clash(path, avg_by_name, drop_names=None, score_by_name=None):
    """改名（前缀「【速度 XM】」）、按综合分排序、剔除超时节点并同步 proxy-groups 引用，置顶时间占位节点；不删保留节点、不改连接字段。写盘前过 guard。"""
    drop_names = set(drop_names or [])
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
    for old in old_names:
        base = strip_tag(old)
        avg = float(avg_by_name.get(old, 0.0) or 0.0)
        speed_txt = f"{avg:.0f}" if avg >= 10 else f"{avg:.1f}"
        new = f"【速度 {speed_txt}M】{base}"
        mapping[old] = new
    if len(set(mapping.values())) != len(mapping):
        raise RuntimeError("标注后节点名出现重复，拒绝写入")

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
    region_drop = len(region_drop_names)
    if region_drop:
        print(f"[INFO] 地区规则剔除 {region_drop} 个（港台日全留 / 新加坡>=10M / 其他亚洲删 / 欧洲>=15M按速度前20 / 美加按速度前10 / 其他>=10M）", flush=True)
    items = [it for it in items if it[1] not in region_drop_names]
    doc["proxies"] = [{"name": adv, "type": "http", "server": "127.0.0.1", "port": 1}] + [it[0] for it in items]
    kept_new = {it[1] for it in items}
    order = {it[1]: i for i, it in enumerate(items)}
    changed = sum(1 for old, new in mapping.items() if old != new)

    # 分区组：只保留仍在正式版里的节点；成员全被剔除的分区组一并移除（避免空组）
    groups_in = doc.get("proxy-groups") or []
    before_group_names = {str(g.get("name") or "") for g in groups_in if isinstance(g, dict)}
    new_groups = []
    for g in groups_in:
        if not isinstance(g, dict):
            continue
        members = g.get("proxies")
        if not isinstance(members, list):
            new_groups.append(g)
            continue
        gname = str(g.get("name") or "")
        if gname == "🚀 总出口":
            new_groups.append(g)
            continue
        mapped = []
        for m in members:
            nm = mapping.get(m, m)
            if nm in kept_new and nm not in mapped:
                mapped.append(nm)
        mapped.sort(key=lambda m: order.get(m, 9999))
        if mapped:
            g = dict(g)
            g["proxies"] = [adv] + mapped
            new_groups.append(g)
    kept_group_names = {str(g.get("name") or "") for g in new_groups}
    removed_groups = before_group_names - kept_group_names
    for g in new_groups:
        gname = str(g.get("name") or "")
        members = g.get("proxies")
        if gname != "🚀 总出口" or not isinstance(members, list):
            continue
        cleaned = []
        for m in members:
            if m in removed_groups:
                continue
            if m in kept_new or m in kept_group_names or m in ("DIRECT", "REJECT"):
                if m not in cleaned:
                    cleaned.append(m)
        g["proxies"] = cleaned
    doc["proxy-groups"] = new_groups

    # header：保留文件顶部注释头，替换统计行与测速备注行
    header_in = []
    for line in raw.splitlines():
        if line.startswith("#"):
            header_in.append(line)
        else:
            break
    header = []
    for l in header_in:
        if l.startswith("# 测速备注") or l.startswith("# 置顶节点为") or l.startswith("# 节点数:"):
            continue
        if l.startswith("# 阶段:"):
            continue
        header.append(l)
    header.append(
        f"# 节点数: {len(items)} | 排除 openvpn / reality / 中国大陆 / 中东 | 本机 mihomo 下载测速（前缀「【速度 XM】」=均速 Mbps），"
        f"超时/无响应节点已剔除（剔除 {dropped_present} 个） | 分组: "
        + " / ".join(
            f"{g.get('name')}:{len([m for m in (g.get('proxies') or []) if not is_advisory(m)])}"
            for g in new_groups if str(g.get("name") or "") != "🚀 总出口"
        )
    )
    header.append("# 测速备注(三轮下载测速 + Google/GitHub/X/电报 4 目标 TTFB): 节点名前缀「【速度 XM】」=均速 Mbps；节点与各分组内按综合分排序（速度分60% + 延迟分40%，延迟分按4目标TTFB均值，500ms满分/2500ms零分）；三轮均无数据节点已剔除")
    header.append("# 地区规则: 0M全删；港/台/日全部保留不设门槛；新加坡>=10M；其他亚洲国家删；欧洲>=15M按速度取前20；美国/加拿大按速度各取前10（不足10全留）；其他>=10M")
    header.append("# 置顶节点为生成时间占位（不可连接）: " + adv)

    body = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
    full_text = "\n".join(header) + "\n" + body

    # 写盘前敏感信息闸门
    try:
        import guard  # noqa: E402
        leak = guard.scan_clash_text(full_text, doc)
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
    return changed, len(doc["proxies"]), dropped_present, region_drop_old


def main():
    ap = argparse.ArgumentParser(description="mihomo 节点下载速度实测 + 备注标注")
    ap.add_argument("--config", default=CONFIG, help="clash.yaml 路径")
    ap.add_argument("--bytes", type=int, default=4_000_000, help="单节点单轮下载字节数")
    ap.add_argument("--timeout", type=int, default=15, help="单节点单轮下载超时（秒）")
    ap.add_argument("--concurrency", type=int, default=5, help="并发节点数")
    ap.add_argument("--batch-size", type=int, default=120,
                    help="每批节点数（每批单独起一个 mihomo，控制同时打开的 listener/文件句柄数，默认 120）")
    ap.add_argument("--rounds", type=int, default=3, help="测速轮数（默认 3；全部轮次无数据才剔除）")
    ap.add_argument("--delay-workers", type=int, default=32, help="延迟测试并发")
    ap.add_argument("--no-prefilter", action="store_true", help="关闭本机延迟预筛（全部节点都做完整测速）")
    ap.add_argument("--prefilter-workers", type=int, default=64, help="本机延迟预筛并发（默认 64）")
    ap.add_argument("--prefilter-delay", type=int, default=2000, help="本机延迟预筛阈值毫秒（默认 2000，失败重试一次）")
    ap.add_argument("--prefilter-per-group", type=int, default=50, help="预筛后每组按本机延迟保留前 N（默认 50；0=不限；港/台/日组始终不限）")
    ap.add_argument("--target-repeats", type=int, default=TARGET_REPEATS, help="每个目标 TTFB 测几次（默认 2）")
    ap.add_argument("--target-timeout", type=int, default=TARGET_TIMEOUT_S, help="单次目标请求超时秒数（默认 6）")
    ap.add_argument("--target-concurrency", type=int, default=8, help="目标延迟并发节点数（默认 8）")
    ap.add_argument("--no-annotate", action="store_true", help="只测速并输出清单，不修改 clash.yaml")
    ap.add_argument("--drop-timeout", action=argparse.BooleanOptionalAction, default=True,
                    help="剔除所有轮次下载均无数据（超时/无响应）的节点，默认开启；--no-drop-timeout 保留在文件里")
    ap.add_argument("--json", default="", help="结果 JSON 路径（默认 logs/speedtest-YYYY-MM-DD.json）")
    ap.add_argument("--clash-bin", default="")
    args = ap.parse_args()
    load_local_env()

    with open(args.config, encoding="utf8") as f:
        doc = yaml.safe_load(f) or {}
    proxies = [p for p in (doc.get("proxies") or []) if not is_advisory(p.get("name"))]
    if not proxies:
        print("[FAIL] clash.yaml 没有可用 proxies")
        return 1
    names = [str(p["name"]) for p in proxies]
    gmap = build_group_map(doc, set(names))
    clash_bin = find_clash_bin(args.clash_bin)

    t_start = time.time()
    rounds = max(1, args.rounds)
    print(f"[INFO] 节点 {len(names)} | 轮数 {rounds} | 每节点每轮 {args.bytes/1e6:.1f}MB | "
          f"超时 {args.timeout}s | 并发 {args.concurrency}")

    results = {n: [] for n in names}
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
    print(f"[INFO] 分 {len(delay_batches)} 批延迟预筛（每批≤{args.batch_size} 节点）", flush=True)
    delays = {}
    for bi, batch in enumerate(delay_batches, 1):
        bnames = [str(p["name"]) for p in batch]

        def probe_delay(api, ports, bnames=bnames):
            out = {}
            with ThreadPoolExecutor(max_workers=max(1, args.prefilter_workers)) as ex:
                futs = {ex.submit(measure_delay_retry, api, n, args.prefilter_delay): n for n in bnames}
                for fut in as_completed(futs):
                    out[futs[fut]] = fut.result()
            return out

        delays.update(run_with_batch_mihomo(batch, probe_delay))
        print(f"[INFO] 延迟批次 {bi}/{len(delay_batches)} 完成（{len(bnames)} 节点，累计 {time.time()-t_start:.0f}s）", flush=True)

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
            # 港/台/日全部保留（不设速度门槛）：不做每组前 N 预筛裁剪，可达即进入完整测速
            if args.prefilter_per_group > 0 and g not in ("🇭🇰 香港组", "🇹🇼 台湾组", "🇯🇵 日本组"):
                items = items[: args.prefilter_per_group]
            kept_names.extend(items)
        pre_dropped = set(names) - set(kept_names)
        print(
            f"[INFO] 本机延迟预筛(≤{args.prefilter_delay}ms，失败重试1次): 存活 {len(alive)} / {len(names)} | "
            f"每组前 {args.prefilter_per_group or '不限'} -> 进入完整测速 {len(kept_names)} | 预筛剔除 {len(pre_dropped)}",
            flush=True,
        )

    tgt = {n: {} for n in kept_names}
    kept_batches = list(chunks(kept_names, args.batch_size))
    print(f"[INFO] 目标延迟+测速分 {len(kept_batches)} 批（{len(kept_names)} 节点）：{len(TARGETS)} 目标 × {args.target_repeats} 次，"
          f"下载 {rounds} 轮 × {args.bytes/1e6:.1f}MB", flush=True)
    done_t = 0
    done_round = {r: 0 for r in range(1, rounds + 1)}
    for bi, batch_names in enumerate(kept_batches, 1):
        batch_proxies = [proxy_by_name[n] for n in batch_names]

        def full_test(api, ports, batch_names=batch_names):
            nonlocal done_t
            with ThreadPoolExecutor(max_workers=max(1, args.target_concurrency)) as ex:
                futs = {ex.submit(measure_targets, ports[n], args.target_repeats, args.target_timeout): n for n in batch_names}
                for fut in as_completed(futs):
                    n = futs[fut]
                    tgt[n] = fut.result()
                    done_t += 1
                    if done_t % 20 == 0 or done_t == len(kept_names):
                        print(f"[INFO] 目标延迟进度 {done_t}/{len(kept_names)} ({time.time()-t_start:.0f}s)", flush=True)
            for rnd in range(1, rounds + 1):
                with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as ex:
                    futs = {ex.submit(measure_speed, ports[n], n, args.bytes, args.timeout): n for n in batch_names}
                    for fut in as_completed(futs):
                        n, res = fut.result()
                        res["round"] = rnd
                        results[n].append(res)
                        done_round[rnd] += 1
                        if done_round[rnd] % 20 == 0 or done_round[rnd] == len(kept_names):
                            print(f"[INFO] 第 {rnd}/{rounds} 轮进度 {done_round[rnd]}/{len(kept_names)} ({time.time()-t_start:.0f}s)", flush=True)

        run_with_batch_mihomo(batch_proxies, full_test)
        print(f"[INFO] 测速批次 {bi}/{len(kept_batches)} 完成（{len(batch_names)} 节点，累计 {time.time()-t_start:.0f}s）", flush=True)

    drop = set()
    if args.drop_timeout:
        # 本机延迟预筛剔除（不可达 / 超过阈值 / 组内裁剪）+ 完整测速三轮均无数据的节点
        drop = set(pre_dropped) | {n for n in kept_names if not any(s.get("ok") for s in results[n])}
        # 0 兆剔除：三轮均速 <ZERO_MBPS（四舍五入显示 0.0M）视为 0M 不可用；港台日也不留 0M
        zero = {n for n in kept_names if sum(float(s.get("mbps") or 0) for s in results[n]) / max(1, len(results[n])) < ZERO_MBPS}
        drop |= zero
        if zero:
            print(f"[INFO] 0 兆/极低速剔除 {len(zero)} 个: {list(zero)[:5]}", flush=True)

    rows = []
    for n in names:
        samples = results[n]
        oks = [s["mbps"] for s in samples if s.get("ok")]
        avg = round(sum(oks) / len(oks), 2) if oks else 0.0
        tg = tgt.get(n) or {}
        lat_parts = []
        for k in TARGETS:
            vals = [v for v in (tg.get(k) or []) if v]
            lat_parts.append(sum(vals) / len(vals) if vals else LAT_FAIL_MS)
        lat = round(sum(lat_parts) / len(lat_parts), 1) if lat_parts else None
        rows.append({
            "name": n,
            "group": gmap.get(n, "?"),
            "delay_ms": delays.get(n),
            "rounds": [{"ok": s.get("ok", False), "mbps": s.get("mbps", 0.0),
                        "secs": s.get("secs", 0), "note": s.get("note", "")} for s in samples],
            "mbps_avg": avg,
            "targets": {k: (tg.get(k) or []) for k in TARGETS},
            "latency_ms": lat,
            "speed_score": round(score_speed(avg), 1),
            "latency_score": round(score_latency(lat), 1),
            "score": composite_score(avg, lat),
            "prefilter_dropped": n in pre_dropped,
            "dropped": n in drop,
        })
    rows.sort(key=lambda x: (-x["score"], -x["mbps_avg"], x["name"]))

    ok_cnt = sum(1 for r in rows if any(s["ok"] for s in r["rounds"]))
    print(f"\n=== 综合分清单（速度60%+延迟40%，高→低）===")
    print(f"{'#':>2} {'综合':>5} {'均速Mbps':>8} {'目标延迟ms':>10} {'各轮Mbps':>12}  节点")
    for i, r in enumerate(rows, 1):
        lat = "-" if r["latency_ms"] is None else f"{r['latency_ms']:.0f}"
        per = "/".join(f"{s['mbps']:.1f}" if s["ok"] else "0" for s in r["rounds"])
        print(f"{i:>2} {r['score']:>5.1f} {r['mbps_avg']:>8.2f} {lat:>10} {per:>12}  {r['name']}")

    print("\n=== 分组汇总 ===")
    groups = OrderedDict()
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    for g, items in groups.items():
        speeds = sorted((r["mbps_avg"] for r in items if r["mbps_avg"] > 0), reverse=True)
        if not speeds:
            print(f"{g}: 全部失败（{len(items)}）")
            continue
        med = speeds[len(speeds) // 2]
        scores = [r["score"] for r in items if not r.get("dropped")]
        avg_sc = sum(scores) / len(scores) if scores else 0.0
        print(f"{g}: 节点 {len(items)} | 有响应 {len(speeds)} | 均值中位 {med:.2f} | 最快 {speeds[0]:.2f} | 平均综合分 {avg_sc:.1f}")

    alive_rows = [r for r in rows if not r.get("dropped")]
    print("\n=== 打分统计 ===")
    if alive_rows:
        scs = sorted(r["score"] for r in alive_rows)
        print(f"保留 {len(alive_rows)} | 综合分 最高 {scs[-1]:.1f} / 中位 {scs[len(scs)//2]:.1f} / 最低 {scs[0]:.1f} | 剔除超时 {len(drop)}")

    changed = None
    dropped_n = 0
    if not args.no_annotate:
        avg_by_name = {r["name"]: r["mbps_avg"] for r in rows if not r.get("dropped")}
        score_by_name = {r["name"]: r["score"] for r in rows if not r.get("dropped")}
        changed, total, dropped_n, region_drop_old = annotate_clash(args.config, avg_by_name, drop_names=drop, score_by_name=score_by_name)
        # 地区规则剔除的节点同步标记到结果 JSON/README，避免统计口径与正式配置不一致
        if region_drop_old:
            dropped_set = set(drop) | region_drop_old
            for r in rows:
                if r["name"] in region_drop_old:
                    r["dropped"] = True
            drop = dropped_set
        print(f"\n[ANNOTATE] clash.yaml 已更新: 改名 {changed} / 正式版总节点 {total}（含1个置顶时间节点）/ 剔除超时 {dropped_n} / 地区规则剔除 {len(region_drop_old)}，已按综合分排序")

    json_path = args.json or os.path.join(ROOT, "logs", f"speedtest-{datetime.now().strftime('%Y-%m-%d')}.json")
    try:
        os.makedirs(os.path.dirname(json_path), exist_ok=True)
        with open(json_path, "w", encoding="utf8") as f:
            json.dump({"time": datetime.now().isoformat(timespec="seconds"),
                       "weights": {"speed": W_SPEED, "latency": W_LATENCY},
                       "targets": list(TARGETS),
                       "prefilter": {"enabled": not args.no_prefilter, "delay_ms": args.prefilter_delay,
                                     "per_group": args.prefilter_per_group, "dropped": len(pre_dropped)},
                       "rounds": rounds, "dropped": len(drop), "nodes": rows}, f, ensure_ascii=False, indent=2)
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
