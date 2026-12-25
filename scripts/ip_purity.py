#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IP 欺诈分评分 + 独立纯净排行组（Scamalytics 公开查询，无需 key）。

口径（实测 2026-12-24 / 2026-12-26 Master 定）：
- https://scamalytics.com/ip/<ip> 页面给出 "Fraud Score: N"（0-100，越低越干净）与风险等级。
- 标签直接写原始欺诈分「【欺诈 XX】」，按欺诈分升序排列，0 分最干净排第一。
- 明细 JSON 同时保留 fraud（原始欺诈分）与 purity（100 - fraud，仅供换算参考）。
- 域名型 server 用 geoip.resolve_domains（阿里 DoH）解析 A 记录，绕开本机 fake-ip。
- 仅作公开情报参考：Scamalytics 基于其可见 Web 流量评估，且本批节点均为公共代理/机房 IP，
  低分不代表目标站注册必然通过。

行为（Master 2026-12-24 定，2026-12-26 标签口径更新）：
- 原节点名与原策略组成员一律保持原样（仍为「【速度 XM】地区」）。
- 仅新增同名配置的「纯净排行副本」，命名「【欺诈分】【速度值】地区」（如「【0】【22M】🇺🇸 美国 #3」，
  只保留分数与速度数值，省去文字，保证地区名完整可见），
  全部放进独立策略组「🛡️ 纯净 IP 排行」（select，按欺诈分升序，首位最干净），
  并把该组与全部纯净副本一起挂到「🚀 手动选择」中「♻️ 自动选择」之后。
- 幂等：重复运行先清除旧的纯净副本及其在「🚀 手动选择」中的引用，再按最新分数重建。
- 明细写 logs/ip-purity-<date>.json；写盘前过 guard。

用法: python3 scripts/ip_purity.py [--config clash.yaml] [--workers 6]
"""
import argparse
import json
import os
import re
import sys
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


def score_servers(servers, workers=6, log=print):
    """server（IP 或域名）-> {ip, fraud, purity, level}；失败的条目不在结果里。"""
    servers = list(dict.fromkeys(str(s or "").strip() for s in servers if str(s or "").strip()))
    domains = [s for s in servers if not IPV4_RE.match(s)]
    dom_ips = geoip.resolve_domains(domains, workers=16) if domains else {}
    pairs = []
    for s in servers:
        ip = s if IPV4_RE.match(s) else dom_ips.get(s.lower(), "")
        if ip:
            pairs.append((s, ip))
    unique_ips = list(dict.fromkeys(ip for _, ip in pairs))
    log(f"[PURITY] 待查 {len(servers)} 个 server（域名解析 {len(domains)} 个 -> {len(dom_ips)} 个 IP），唯一 IP {len(unique_ips)} 个")
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        raw = dict(zip(unique_ips, ex.map(_fetch_one, unique_ips)))
    out = {}
    for s, ip in pairs:
        info = raw.get(ip)
        if info:
            out[s] = dict(info, ip=ip)
    failed = sum(1 for v in raw.values() if v is None)
    if failed:
        log(f"[PURITY][WARN] {failed} 个 IP 查询失败，按未知处理并排在末尾")
    return out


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

    # 原节点按原始欺诈分升序建副本（0 分最干净排首位，未知分排末尾）
    ranked = []
    for p in proxies:
        info = scored.get(str(p.get("server") or "").strip())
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

    # 挂到 🚀 手动选择：♻️ 自动选择 → 🛡️ 纯净 IP 排行 → 全部纯净副本 → 其余成员
    # 纯净副本列入手动选择，便于客户端下拉直接手动选到；其他组引用一律不动
    for g in groups:
        if isinstance(g, dict) and str(g.get("name")) == MAIN_GROUP_NAME:
            members = [str(m) for m in (g.get("proxies") or [])
                       if str(m) != PURITY_GROUP_NAME
                       and not CLONE_TAG_RE.match(str(m).strip())]
            idx = members.index(AUTO_GROUP_NAME) + 1 if AUTO_GROUP_NAME in members else 0
            members[idx:idx] = [PURITY_GROUP_NAME] + clone_names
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
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()

    with open(args.config, encoding="utf8") as f:
        doc = yaml.safe_load(f) or {}
    original = [p for p in (doc.get("proxies") or [])
                if not CLONE_TAG_RE.match(str(p.get("name") or "").strip())]
    servers = [str(p.get("server") or "").strip() for p in original]
    scored = score_servers(servers, workers=args.workers)
    stat = apply_purity(args.config, scored)

    detail = {
        "time": datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S"),
        "source": "https://scamalytics.com/ip/<ip> (Fraud Score 0-100, 越低越干净; purity=100-fraud 仅供换算参考)",
        "nodes": [
            {
                "name": clone_name(str(p.get("name")), scored[str(p.get("server") or "").strip()]["fraud"]),
                "original_name": str(p.get("name")),
                "server": str(p.get("server")),
                "ip": scored[str(p.get("server") or "").strip()]["ip"],
                "fraud": scored[str(p.get("server") or "").strip()]["fraud"],
                "purity": scored[str(p.get("server") or "").strip()]["purity"],
                "level": scored[str(p.get("server") or "").strip()]["level"],
            }
            for p in original
            if str(p.get("server") or "").strip() in scored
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
        print(f"[PURITY][OK] 欺诈分 最低 {vals[0]} / 中位 {vals[len(vals)//2]} / 最高 {vals[-1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
