#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IP 欺诈分评分 + 独立纯净排行组（Scamalytics 公开查询，无需 key）。

口径（2026-12-26 Master 定：改标出口分 + 双源 + 出口归属重标）：
- https://scamalytics.com/ip/<ip> 页面给出 "Fraud Score: N"（0-100，越低越干净）与风险等级。
- 标签写「出口 IP」的原始欺诈分：逐节点经临时 mihomo socks listener 真实连接，
  查出口 IP（ip-api.com JSON，备用 api.ipify.org，同时记录出口国家/城市），再对出口 IP 评分。
- 双源取较高分（Master 2026-12-26 定，学习 Master VPN 客户端多源扣分口径；其面板标注
  来源 iplocate.io·ipquery.io·proxycheck.io）：Scamalytics + proxycheck.io（免 key 100/天，
  超额自动回退 Scamalytics 单源）；明细 JSON 记录 fraud_scam / fraud_pc / pc_proxy / pc_type。
  单源 Scamalytics 漏检实测严重：0 分出口 IP 在 proxycheck 为 risk 98-100（SOCKS4 代理）。
- 出口归属重标（Master 2026-12-26 定；同日加 3 次采样）：每节点出口采样 3 次（间隔 1s），
  3 次出口国家一致才按出口国家重标 geo 段（全组引用同步改名）并归入对应地区组；
  出口轮换（3 次出口国家不全一致）的节点保留原标称、名尾加「 🔀」标记并归入「🌍 其他节点」；
  地区组成员按最终归属重新归类，空组移除；缺失的地区组按 scripts/flclash_template.yaml 补建；
  手动选择重建为：自动选择 → 存活地区组 → 原节点 → 更新时间。
- 拿不到出口 IP 的节点（连接失败/查询超时）回退入口 IP（server 域名阿里 DoH 解析）评分；
  明细 JSON 用 src 区分：exit=出口实测 / entry=入口回退；exit_samples 记 3 次采样、rotating 标轮换。
- 明细 JSON 同时保留 fraud（原始欺诈分）与 purity（100 - fraud，仅供换算参考）。
- 仅作公开情报参考：免费节点均为公共代理/机房 IP，机房类型在任何风控库都会扣分（Master 的
  VPN 客户端机房 -25），低分只代表无代理/滥用记录；出口 IP 会轮换，标签代表测速时刻落地。

行为（Master 2026-12-24 定，2026-12-26 标签口径更新）：
- 原节点名与原策略组成员一律保持原样（仍为「【速度 XM】地区」）。
- 仅新增同名配置的「纯净排行副本」，命名「【欺诈分】【速度值】地区」（如「【0】【22M】🇺🇸 美国 #3」，
  只保留分数与速度数值，省去文字，保证地区名完整可见），
  全部放进独立策略组「🛡️ 纯净 IP 排行」（select，按欺诈分升序，首位最干净）。
- 「🚀 手动选择」定序（Master 2026-12-26 定）：♻️ 自动选择 → 全部地区组（在前）
  → 🛡️ 纯净 IP 排行（只挂组入口，纯净副本全部只在该组内）→ 原节点 → 更新时间；
  欺诈分标签只出现在纯净排行组内的副本上，其余组一律只有速度标签。
- 幂等：重复运行先清除旧的纯净副本及其在「🚀 手动选择」中的引用，再按最新分数重建。
- 明细写 logs/ip-purity-<date>.json；写盘前过 guard。

用法: python3 scripts/ip_purity.py [--config clash.yaml] [--workers 6]
"""
import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import geoip  # noqa: E402
import guard  # noqa: E402

PURITY_GROUP_NAME = "🛡️ 纯净 IP 排行"
MAIN_GROUP_NAME = "🚀 手动选择"
AUTO_GROUP_NAME = "♻️ 自动选择"
CLONE_TAG_RE = re.compile(
    r"^【(?:纯净\s*\d+|欺诈\s*\d+|\d+)】\s*(?:【\d+(?:\.\d+)?\s*[M兆]】\s*)?"
)
SPEED_TAG_RE = re.compile(r"^(【速度\s*\d+(?:\.\d+)?\s*[M兆]】)\s*")
FRAUD_SCORE_RE = re.compile(r"Fraud Score:\s*(\d+)")
RISK_LEVEL_RE = re.compile(r'panel_title[^>]*>\s*([^<]+?)\s*</div>')
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
SCAMALYTICS_URL = "https://scamalytics.com/ip/{ip}"
PROXY_URL = "http://127.0.0.1:7890"
# 出口 IP 实测：经节点 socks listener 查询（ip-api 免费无 key，按出口 IP 限频，互不冲突）
EXIT_IP_URL = "http://ip-api.com/json/?fields=status,message,query,country,countryCode,city"
EXIT_IP_FALLBACK_URL = "https://api.ipify.org?format=text"
EXIT_SAMPLES = 3          # 每节点出口采样次数（多次一致才认稳定出口）
EXIT_SAMPLE_GAP = 1.0     # 采样间隔（秒）
ROTATE_MARK = "🔀"        # 出口轮换标记（名尾空格分隔）
TEMPLATE_PATH = os.path.join(HERE, "flclash_template.yaml")
# 双源欺诈分（Master 2026-12-26 定：学习 Master VPN 客户端的多源扣分口径）：
# Scamalytics 单源漏检实测严重（0 分 IP 在 proxycheck 为 risk 98-100 / proxy=yes），
# proxycheck.io 是 Master VPN 客户端的判定来源之一（其面板标注来源 iplocate.io·ipquery.io·proxycheck.io），
# 免 key 100 次/天，超额自动回退 Scamalytics 单源；标签取两源较高分。
PROXYCHECK_URL = "https://proxycheck.io/v2/{ip}?risk=1&vpn=1&asn=1"


def _opener(use_proxy=False):
    if use_proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": PROXY_URL, "https": PROXY_URL})
        )
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch_one(ip, timeout=20):
    """返回 {fraud, purity, level}；失败返回 None。直连优先，失败走本机代理重试。"""
    for use_proxy in (False, True):
        for attempt in range(2):
            try:
                with _opener(use_proxy).open(SCAMALYTICS_URL.format(ip=ip), timeout=timeout) as r:
                    html = r.read().decode("utf8", errors="ignore")
                m = FRAUD_SCORE_RE.search(html)
                if not m:
                    continue
                fraud = int(m.group(1))
                lvl = RISK_LEVEL_RE.search(html)
                return {
                    "fraud": fraud,
                    "purity": 100 - fraud,
                    "level": lvl.group(1).strip() if lvl else "",
                }
            except Exception:
                if attempt == 0:
                    time.sleep(0.5)
    return None


def _proxycheck_one(ip, timeout=15):
    """proxycheck.io 查询（免费无 key，100/天）。返回 {risk, proxy, type} 或 None。"""
    for attempt in range(2):
        try:
            with _opener(True).open(PROXYCHECK_URL.format(ip=ip), timeout=timeout) as r:
                j = json.loads(r.read().decode("utf8", errors="ignore") or "{}")
            info = j.get(ip) if isinstance(j, dict) else None
            if j.get("status") != "ok" or not isinstance(info, dict):
                return None
            out = {}
            try:
                out["risk"] = int(info.get("risk"))
            except (TypeError, ValueError):
                out["risk"] = None
            out["proxy"] = str(info.get("proxy") or "")
            out["type"] = str(info.get("type") or "")
            return out
        except Exception:
            if attempt == 0:
                time.sleep(0.5)
    return None


def score_exit_ips(unique_ips, workers, log=print):
    """双源评分：Scamalytics fraud + proxycheck risk，取较高分；单源失败用另一源。

    返回 {ip: {fraud, purity, level, fraud_scam, fraud_pc, pc_proxy, pc_type}}。
    """
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        scam = dict(zip(unique_ips, ex.map(_fetch_one, unique_ips)))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        pc = dict(zip(unique_ips, ex.map(_proxycheck_one, unique_ips)))
    out = {}
    pc_fail = 0
    for ip in unique_ips:
        s, p = scam.get(ip), pc.get(ip)
        if p is None:
            pc_fail += 1
        frauds = [v["fraud"] for v in (s,) if v]
        if p and p.get("risk") is not None:
            frauds.append(p["risk"])
        if not frauds:
            continue
        fraud = max(frauds)
        out[ip] = {
            "fraud": fraud,
            "purity": 100 - fraud,
            "level": s["level"] if s else "",
            "fraud_scam": s["fraud"] if s else None,
            "fraud_pc": p.get("risk") if p else None,
            "pc_proxy": p.get("proxy") if p else "",
            "pc_type": p.get("type") if p else "",
        }
    if pc_fail:
        log(f"[PURITY][WARN] proxycheck {pc_fail} 个 IP 查询失败（超额/超时），该部分按 Scamalytics 单源")
    return out


def _exit_via_curl(port, timeout_s=15):
    """经节点 socks listener 查出口 IP；返回 {ip, country, country_code} 或 None。"""
    for url in (EXIT_IP_URL, EXIT_IP_FALLBACK_URL):
        for attempt in range(2):
            try:
                out = subprocess.run(
                    ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}",
                     "--max-time", str(timeout_s), url],
                    capture_output=True, text=True, timeout=timeout_s + 5,
                )
                txt = (out.stdout or "").strip()
                if not txt:
                    continue
                if txt.startswith("{"):
                    j = json.loads(txt)
                    if j.get("status") == "success" and j.get("query"):
                        return {
                            "ip": str(j["query"]),
                            "country": str(j.get("country") or ""),
                            "country_code": str(j.get("countryCode") or ""),
                            "city": str(j.get("city") or ""),
                        }
                elif IPV4_RE.match(txt):
                    return {"ip": txt, "country": "", "country_code": ""}
            except Exception:
                if attempt == 0:
                    time.sleep(0.5)
    return None


def _probe_exit(port, timeout_s=15):
    """同一节点连续采样 EXIT_SAMPLES 次出口 IP，判断出口是否轮换。

    返回 {ip, country, country_code, city, exit_codes, rotating, samples} 或 None。
    - exit_codes：有效出口国家码去重排序集合；
    - rotating：出口国家码多于 1 个即为轮换；
    - 代表出口 ip/country/city：多数票（并列取最后一次采样）对应的那次结果。
    """
    got = []
    for i in range(max(1, EXIT_SAMPLES)):
        r = _exit_via_curl(port, timeout_s)
        if r:
            got.append(r)
        if i < EXIT_SAMPLES - 1:
            time.sleep(EXIT_SAMPLE_GAP)
    if not got:
        return None
    codes = [str(r.get("country_code") or "").upper() for r in got]
    valid = [c for c in codes if c]
    if valid:
        uniq = sorted(set(valid))
        rotating = len(uniq) > 1
        top_cc = max(uniq, key=lambda c: (valid.count(c), codes.index(c)))
        rep = next(r for r in reversed(got)
                   if str(r.get("country_code") or "").upper() == top_cc)
    else:
        uniq, rotating, rep = [], False, got[-1]
    out = dict(rep)
    out["exit_codes"] = uniq
    out["rotating"] = rotating
    out["samples"] = [{"ip": r.get("ip", ""),
                       "cc": str(r.get("country_code") or "").upper()} for r in got]
    return out


def collect_exit_ips(proxies, workers=8, timeout_s=15, log=print):
    """逐节点经临时 mihomo socks listener 真实连接查出口 IP（每节点采样 EXIT_SAMPLES 次）。

    复用 speedtest 的 mihomo 机制（每节点绑独立 socks listener），测完即关。
    """
    import speedtest as st

    items = [p for p in proxies if not st.is_advisory(p.get("name"))]
    st.load_local_env()
    clash_bin = st.find_clash_bin("")
    log(f"[PURITY] 出口 IP 实测：临时 mihomo 绑 {len(items)} 个节点（并发 {workers}），"
        f"每节点采样 {EXIT_SAMPLES} 次，经节点查 {EXIT_IP_URL}")
    out = {}
    with tempfile.TemporaryDirectory(prefix="mihomo-purity-") as tmpdir:
        proc, api, ports = st.start_mihomo(clash_bin, items, tmpdir)
        try:
            def work(pair):
                name, port = pair
                return name, _probe_exit(port, timeout_s)

            pairs = [(str(p["name"]), ports[str(p["name"])])
                     for p in items if str(p["name"]) in ports]
            with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
                for name, info in ex.map(work, pairs):
                    if info:
                        out[name] = info
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    rot = sum(1 for v in out.values() if v.get("rotating"))
    log(f"[PURITY] 出口 IP 拿到 {len(out)}/{len(items)} 个（出口轮换 {rot} 个）；"
        f"拿不到的节点回退入口 IP 评分")
    return out


GEO_TAIL_RE = re.compile(r"\s*#\d+\s*$")


def _exit_geo_name(orig_name, cc, city_cn, st):
    """【速度 XM】旧geo...[#N] -> 【速度 XM】{出口flag} {出口国名}[ {城市}][#N]。

    出口国家与名字标称不同时整体替换 geo 段（入口城市大概率失真，优先出口城市映射，
    映射表没有的省略城市）；出口国家一致时原样返回。
    """
    n = str(orig_name or "").strip()
    m = SPEED_TAG_RE.match(n)
    speed_tag = m.group(1) if m else ""
    rest = n[m.end():] if m else n
    tm = GEO_TAIL_RE.search(rest)
    tail = tm.group(0).strip() if tm else ""
    new_geo = f"{st._flag_emoji(cc)} {st.GEO_COUNTRY_CN.get(cc, cc)}"
    if city_cn:
        new_geo += f" {city_cn}"
    out = (speed_tag + new_geo if speed_tag else new_geo) + ((" " + tail) if tail else "")
    return out.strip()


def _strip_rotate_mark(name):
    n = str(name or "").strip()
    sfx = " " + ROTATE_MARK
    if n.endswith(sfx):
        n = n[:-len(sfx)].rstrip()
    return n


def rename_and_regroup(path, exit_by_name, log=print):
    """按实际出口国家重标节点名 + 重建地区分组（Master 2026-12-26 定，含多次采样口径）。

    - 出口 3 次采样国家一致且 != 名字标称：geo 段整体替换为出口国家，全组引用同步改名；
    - 出口轮换（3 次采样国家不全一致）：保留原标称，名尾加「 🔀」，归入「🌍 其他节点」；
    - 地区组成员按最终归属重新归类，空地区组整组移除；缺失的地区组按模板补建；
    - 手动选择重建：自动选择 → 存活地区组 → 原节点 → 更新时间；
    - 返回改名映射 {旧名: 新名}（含加/去 🔀 标记）。
    """
    import speedtest as st

    with open(path, encoding="utf8") as f:
        text = f.read()
    doc = yaml.safe_load(text) or {}
    proxies = doc.get("proxies") or []
    groups = doc.get("proxy-groups") or []
    originals = [p for p in proxies if not CLONE_TAG_RE.match(str(p.get("name") or "").strip())]
    if not originals:
        raise RuntimeError("无原节点")

    used = {str(p.get("name")).strip() for p in proxies}
    rename_map = {}
    name_cc = {}
    rotating_names = set()
    renamed = marked = cleared = 0
    for p in originals:
        old = str(p.get("name") or "").strip()
        base = _strip_rotate_mark(old)
        ex = exit_by_name.get(old) or {}
        cc = str(ex.get("country_code") or "").upper()
        revolving = bool(ex.get("rotating"))
        claimed = st.region_code(base)
        if not cc:
            cc = claimed
        if revolving:
            new = base + " " + ROTATE_MARK
        elif not cc or claimed == cc:
            new = base
        else:
            city_cn = st.GEO_CITY_CN.get(str(ex.get("city") or "").strip().lower(), "")
            new = _exit_geo_name(base, cc, city_cn, st)
        if new != old and new in used:
            head = base if revolving else new
            tm = GEO_TAIL_RE.search(head)
            k = 2
            while True:
                cand = (head[:tm.start()].rstrip() if tm else head) + f" #{k}"
                if revolving:
                    cand += " " + ROTATE_MARK
                if cand not in used:
                    break
                k += 1
            new = cand
        if revolving:
            rotating_names.add(new)
            cc = ""
        elif new != old:
            rotating_names.discard(old)
        name_cc[new] = cc
        if new != old:
            p["name"] = new
            used.add(new)
            rename_map[old] = new
            if revolving:
                marked += 1
            elif old.endswith(" " + ROTATE_MARK):
                cleared += 1
            else:
                renamed += 1

    # 全组引用同步改名（自动选择/服务组/手动选择成员）
    for g in groups:
        if isinstance(g, dict):
            g["proxies"] = [rename_map.get(str(m), str(m)) for m in (g.get("proxies") or [])]

    # 地区组按最终归属重新归类（轮换节点统一归「🌍 其他节点」）；空组整组移除（组与所有引用）
    other_group = getattr(st, "OTHER_GROUP_NAME", "🌍 其他节点")
    order_index = {str(p.get("name")): i for i, p in enumerate(originals)}
    buckets = {}
    for p in originals:
        nm = str(p.get("name"))
        tg = other_group if nm in rotating_names else st.geo_group_of(name_cc.get(nm, ""))
        buckets.setdefault(tg, []).append(nm)
    region_removed = []
    for g in groups:
        nm = str(g.get("name"))
        if nm in st.REGION_GROUPS_NEW:
            members = sorted(buckets.get(nm, []), key=lambda x: order_index.get(x, 1 << 30))
            if members:
                g["proxies"] = members
            else:
                region_removed.append(nm)
    if region_removed:
        groups = [g for g in groups if str(g.get("name")) not in region_removed]
        for g in groups:
            if isinstance(g, dict):
                g["proxies"] = [str(m) for m in (g.get("proxies") or []) if str(m) not in region_removed]

    # 缺失地区组按模板补建（空组被移除后节点回流时不再丢失）
    created_regions = []
    tpl_groups = []
    try:
        with open(TEMPLATE_PATH, encoding="utf8") as f:
            tpl_groups = (yaml.safe_load(f) or {}).get("proxy-groups") or []
    except OSError:
        tpl_groups = []
    tpl_by_name = {str(g.get("name")): g for g in tpl_groups if isinstance(g, dict)}
    tpl_order = [str(g.get("name")) for g in tpl_groups if isinstance(g, dict)]
    for rn in st.REGION_GROUPS_NEW:
        cur = {str(g.get("name")) for g in groups if isinstance(g, dict)}
        if rn in cur or rn not in tpl_by_name:
            continue
        members = sorted(buckets.get(rn, []), key=lambda x: order_index.get(x, 1 << 30))
        if not members:
            continue
        newg = copy.deepcopy(tpl_by_name[rn])
        newg["proxies"] = members
        pos = None
        for prev in reversed(tpl_order[:tpl_order.index(rn)]):
            i_prev = next((i for i, g in enumerate(groups)
                           if isinstance(g, dict) and str(g.get("name")) == prev), None)
            if i_prev is not None:
                pos = i_prev + 1
                break
        if pos is None:
            last_region = max((i for i, g in enumerate(groups) if isinstance(g, dict)
                               and str(g.get("name")) in st.REGION_GROUPS_NEW), default=-1)
            pos = last_region + 1 if last_region >= 0 else len(groups)
        groups.insert(pos, newg)
        created_regions.append(rn)

    # 手动选择重建：自动选择 → 存活地区组（模板顺序）→ 原节点 → 更新时间
    for g in groups:
        if isinstance(g, dict) and str(g.get("name")) == MAIN_GROUP_NAME:
            gset = {str(x.get("name")) for x in groups if isinstance(x, dict)}
            upd = [m for m in (g.get("proxies") or [])
                   if m in gset and m not in st.REGION_GROUPS_NEW
                   and m not in (AUTO_GROUP_NAME, PURITY_GROUP_NAME)]
            regions = [r for r in st.REGION_GROUPS_NEW if r in gset]
            g["proxies"] = ([AUTO_GROUP_NAME] if AUTO_GROUP_NAME in gset else []) \
                + regions + [str(p.get("name")) for p in originals] + upd
            break

    doc["proxies"] = proxies
    doc["proxy-groups"] = groups
    body = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
    header = []
    for line in text.splitlines():
        if line.startswith("#"):
            header.append(line)
        else:
            break
    full_text = ("\n".join(header) + "\n" if header else "") + body
    leak = guard.scan_clash_text(full_text, doc)
    if leak:
        raise RuntimeError(f"改名结果被 guard 拦截: {leak[:3]}")
    tmp = path + ".rename.tmp"
    with open(tmp, "w", encoding="utf8") as f:
        f.write(full_text)
    os.replace(tmp, path)

    moved = [(o, rename_map[o]) for o in rename_map]
    log(f"[PURITY][OK] 出口归属重标：按出口改名 {renamed} 个、轮换加{ROTATE_MARK} {marked} 个、"
        f"恢复稳定去{ROTATE_MARK} {cleared} 个"
        + (f"（如 {moved[0][0]} -> {moved[0][1]}）" if moved else "")
        + f"；地区组重建（空组移除 {len(region_removed)} 个：{region_removed or '无'}；"
        f"按模板补建 {len(created_regions)} 个：{created_regions or '无'}）")
    return rename_map


def clone_name(orig_name, fraud):
    """【速度 XM】地区 -> 【欺诈分】【速度值】地区（如「【0】【22M】🇺🇸 美国 #3」），
    只保留分数与速度数值、省去文字；无速度标签时只加欺诈分前缀。"""
    n = str(orig_name or "").strip()
    speed_tag = ""
    rest = n
    m = SPEED_TAG_RE.match(n)
    if m:
        sm = re.match(r"【速度\s*(\d+(?:\.\d+)?\s*[M兆])】", m.group(1))
        if sm:
            speed_tag = f"【{sm.group(1).replace(' ', '')}】"
        rest = n[m.end():]
    return f"【{fraud}】{speed_tag}{rest}"


def apply_purity(path, scored, log=print):
    """仅新增纯净排行榜副本与独立分组，原节点/原组保持不变。"""
    with open(path, encoding="utf8") as f:
        text = f.read()
    doc = yaml.safe_load(text) or {}
    proxies = doc.get("proxies") or []
    groups = doc.get("proxy-groups") or []
    if not proxies:
        raise RuntimeError("clash.yaml 无 proxies")

    # 幂等：清除旧的纯净副本，只保留原节点
    proxies = [p for p in proxies if not CLONE_TAG_RE.match(str(p.get("name") or "").strip())]
    if not proxies:
        raise RuntimeError("清除旧纯净副本后没有原节点")

    # 原节点按原始欺诈分升序建副本（0 分最干净排首位，未知分排末尾）；scored 按节点名索引
    ranked = []
    for p in proxies:
        info = scored.get(str(p.get("name") or "").strip())
        if not info:
            continue
        clone = dict(p)
        clone["name"] = clone_name(p.get("name"), info["fraud"])
        ranked.append((info["fraud"], clone))
    ranked.sort(key=lambda t: t[0])
    clones = [c for _, c in ranked]

    existing = {str(p.get("name")) for p in proxies}
    dup = [c["name"] for c in clones if c["name"] in existing]
    if dup:
        raise RuntimeError(f"纯净副本与原节点重名: {dup[:3]}")

    doc["proxies"] = proxies + clones
    clone_names = [str(c["name"]) for c in clones]

    # 独立纯净组：放在 ♻️ 自动选择 之后
    pgroup = None
    for g in groups:
        if isinstance(g, dict) and str(g.get("name")) == PURITY_GROUP_NAME:
            pgroup = g
            break
    if pgroup is None:
        pgroup = {"name": PURITY_GROUP_NAME, "type": "select", "proxies": []}
        idx = next((i for i, g in enumerate(groups)
                    if isinstance(g, dict) and str(g.get("name")) == AUTO_GROUP_NAME), -1)
        groups.insert(idx + 1 if idx >= 0 else 0, pgroup)
    pgroup["type"] = "select"
    pgroup["proxies"] = list(clone_names)

    # 挂到 🚀 手动选择（Master 2026-12-26 定序）：
    # ♻️ 自动选择 → 全部地区组（在前）→ 🛡️ 纯净 IP 排行（只挂组入口）→ 原节点 → 更新时间
    # 纯净副本只存在于「🛡️ 纯净 IP 排行」组内；手动选择/自动选择/地区组不带欺诈分标签
    for g in groups:
        if isinstance(g, dict) and str(g.get("name")) == MAIN_GROUP_NAME:
            members = [str(m) for m in (g.get("proxies") or [])
                       if str(m) != PURITY_GROUP_NAME
                       and not CLONE_TAG_RE.match(str(m).strip())]
            gset = {str(x.get("name")) for x in groups if isinstance(x, dict)}
            idx = next((i for i, m in enumerate(members) if m not in gset), None)
            if idx is None:
                idx = (members.index(AUTO_GROUP_NAME) + 1
                       if AUTO_GROUP_NAME in members else len(members))
            members[idx:idx] = [PURITY_GROUP_NAME]
            g["proxies"] = members
            break

    doc["proxy-groups"] = groups

    header = []
    for line in text.splitlines():
        if line.startswith("#"):
            header.append(line)
        else:
            break
    body = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=4096)
    full_text = ("\n".join(header) + "\n" if header else "") + body

    leak = guard.scan_clash_text(full_text, doc)
    if leak:
        raise RuntimeError(f"结果被 guard 拦截: {leak[:3]}")

    tmp = path + ".purity.tmp"
    with open(tmp, "w", encoding="utf8") as f:
        f.write(full_text)
    os.replace(tmp, path)
    top = clone_names[0] if clone_names else "(空)"
    log(f"[PURITY][OK] 原节点 {len(proxies)} 个格式不变；纯净副本 {len(clones)} 个，组「{PURITY_GROUP_NAME}」按欺诈分升序（0 最干净）；首位={top}")
    return {"original": len(proxies), "clones": len(clones), "top": top}


def main():
    ap = argparse.ArgumentParser(description="IP 纯净度评分与纯净优先分组")
    ap.add_argument("--config", default=os.path.join(ROOT, "clash.yaml"))
    ap.add_argument("--workers", type=int, default=6, help="Scamalytics 查询并发")
    ap.add_argument("--exit-workers", type=int, default=8, help="出口 IP 实测并发")
    ap.add_argument("--skip-exit", action="store_true", help="跳过出口 IP 实测，直接用入口 IP 评分")
    args = ap.parse_args()

    with open(args.config, encoding="utf8") as f:
        doc = yaml.safe_load(f) or {}
    original = [p for p in (doc.get("proxies") or [])
                if not CLONE_TAG_RE.match(str(p.get("name") or "").strip())]

    # 1) 出口 IP 实测（Master 2026-12-26 定：标签写出口分）；失败回退入口 IP
    exit_by_name = {}
    if not args.skip_exit:
        try:
            exit_by_name = collect_exit_ips(original, workers=args.exit_workers)
        except Exception as e:
            print(f"[PURITY][WARN] 出口 IP 实测失败，全部回退入口 IP: {e}")

    # 1b) 出口归属重标 + 地区组重建（Master 2026-12-26 定：与 VPN 客户端同口径量真实出口）
    if exit_by_name:
        rename_map = rename_and_regroup(args.config, exit_by_name, log=print)
        if rename_map:
            exit_by_name = {rename_map.get(k, k): v for k, v in exit_by_name.items()}
            with open(args.config, encoding="utf8") as f:
                doc = yaml.safe_load(f) or {}
            original = [p for p in (doc.get("proxies") or [])
                        if not CLONE_TAG_RE.match(str(p.get("name") or "").strip())]

    servers = [str(p.get("server") or "").strip() for p in original]
    domains = [s for s in dict.fromkeys(servers) if s and not IPV4_RE.match(s)]
    dom_ips = geoip.resolve_domains(domains, workers=16) if domains else {}

    target = {}  # name -> (ip, src)
    for p in original:
        name = str(p.get("name") or "").strip()
        ex = exit_by_name.get(name)
        if ex and ex.get("ip"):
            target[name] = (ex["ip"], "exit")
        else:
            s = str(p.get("server") or "").strip()
            ip = s if IPV4_RE.match(s) else dom_ips.get(s.lower(), "")
            if ip:
                target[name] = (ip, "entry")

    unique_ips = sorted({ip for ip, _ in target.values()})
    n_exit = sum(1 for _, src in target.values() if src == "exit")
    print(f"[PURITY] 评分目标 IP：出口实测 {n_exit} / 入口回退 {len(target) - n_exit}，唯一 IP {len(unique_ips)} 个")
    per_ip = score_exit_ips(unique_ips, args.workers, log=print)
    failed = len(unique_ips) - len(per_ip)
    if failed:
        print(f"[PURITY][WARN] {failed} 个 IP 双源均失败，按未知处理并排在末尾")

    scored = {}
    for p in original:
        name = str(p.get("name") or "").strip()
        if name not in target:
            continue
        ip, src = target[name]
        info = per_ip.get(ip)
        if not info:
            continue
        d = dict(info, ip=ip, src=src)
        ex = exit_by_name.get(name) or {}
        if ex.get("country") or ex.get("country_code"):
            d["exit_country"] = ex.get("country", "")
            d["exit_country_code"] = ex.get("country_code", "")
        if ex:
            d["rotating"] = bool(ex.get("rotating"))
            d["exit_codes"] = ex.get("exit_codes", [])
            d["exit_samples"] = ex.get("samples", [])
        scored[name] = d
    stat = apply_purity(args.config, scored)

    detail = {
        "time": datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S"),
        "source": ("https://scamalytics.com/ip/<ip> (Fraud Score 0-100, 越低越干净; purity=100-fraud 仅供换算参考); "
                   "标签写出口 IP 分数（src=exit），拿不到出口的回退入口 IP（src=entry）；"
                   f"每节点出口采样 {EXIT_SAMPLES} 次，exit_codes 为采样到的出口国家码，rotating=出口轮换"),
        "nodes": [
            {
                "name": clone_name(str(p.get("name")), scored[str(p.get("name") or "").strip()]["fraud"]),
                "original_name": str(p.get("name")),
                "server": str(p.get("server")),
                "ip": scored[str(p.get("name") or "").strip()]["ip"],
                "fraud": scored[str(p.get("name") or "").strip()]["fraud"],
                "purity": scored[str(p.get("name") or "").strip()]["purity"],
                "level": scored[str(p.get("name") or "").strip()]["level"],
                "src": scored[str(p.get("name") or "").strip()]["src"],
                "fraud_scam": scored[str(p.get("name") or "").strip()].get("fraud_scam"),
                "fraud_pc": scored[str(p.get("name") or "").strip()].get("fraud_pc"),
                "pc_proxy": scored[str(p.get("name") or "").strip()].get("pc_proxy", ""),
                "pc_type": scored[str(p.get("name") or "").strip()].get("pc_type", ""),
                "rotating": scored[str(p.get("name") or "").strip()].get("rotating", False),
                "exit_codes": scored[str(p.get("name") or "").strip()].get("exit_codes", []),
                "exit_samples": scored[str(p.get("name") or "").strip()].get("exit_samples", []),
                **({"exit_country": scored[str(p.get("name") or "").strip()]["exit_country"],
                    "exit_country_code": scored[str(p.get("name") or "").strip()]["exit_country_code"]}
                   if scored[str(p.get("name") or "").strip()].get("exit_country_code") else {}),
            }
            for p in original
            if str(p.get("name") or "").strip() in scored
        ],
    }
    detail["nodes"].sort(key=lambda x: x["fraud"])
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    out_json = os.path.join(ROOT, "logs", f"ip-purity-{datetime.now().strftime('%Y-%m-%d')}.json")
    with open(out_json, "w", encoding="utf8") as f:
        json.dump(detail, f, ensure_ascii=False, indent=2)
    print(f"[PURITY][OK] 明细写入 {os.path.relpath(out_json, ROOT)}；原 {stat['original']} / 副本 {stat['clones']}")
    if scored:
        vals = sorted(v["fraud"] for v in scored.values())
        nrot = sum(1 for v in scored.values() if v.get("rotating"))
        print(f"[PURITY][OK] 欺诈分 最低 {vals[0]} / 中位 {vals[len(vals)//2]} / 最高 {vals[-1]}；"
              f"出口轮换 {nrot} 个（名尾 {ROTATE_MARK}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
