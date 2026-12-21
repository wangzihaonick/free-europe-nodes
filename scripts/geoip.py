#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机节点真实归属地解析（server -> 国家/城市），不落缓存。

背景：节点名里的国旗/地区是节点提供方自己标的，经常把德国机房标成丹麦。
本模块在延迟预筛后对存活节点做真实归属解析，供 speedtest.py 纠正命名与分组。

数据源（均免费、无 key、不消耗任何积分/token）：
- 域名型 server：DoH（阿里 dns.alidns.com/resolve）解析 A 记录
  （本机 DNS 被 fake-ip 接管，系统解析拿到的是 198.18.x.x 虚拟 IP，不能用）
- IP 归属：ip-api.com/batch（http 免费版，无需 key，100 IP/请求）
  * 实测 100 IP 约 1.2s、400 IP 约 4s（免费额度 15 次/分钟，每次运行 1~4 个请求）
  * 单次运行总耗时：DoH 约 0.3s + ip-api 约 0.8s ≈ 1s（2026-12-21 实测 69 节点 1.1s）

不设本地缓存（Master 2026-12-21 定）：全量无缓存查询仅 ~1s，缓存只省 <1s，
却要多维护 300KB+ 的缓存文件与 TTL 逻辑，收益不抵复杂度。
"""
import json
import re
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DOH_URL = "https://dns.alidns.com/resolve?name={name}&type=A"
IPAPI_BATCH = "http://ip-api.com/batch?fields=query,countryCode,regionName,city,as"


def _opener():
    # 直连，不走本机代理环境变量
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _doh_one(domain, timeout=5):
    url = DOH_URL.format(name=urllib.parse.quote(domain))
    try:
        with _opener().open(url, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf8", errors="ignore"))
        for a in data.get("Answer") or []:
            if int(a.get("type") or 0) == 1:
                ip = str(a.get("data") or "").strip()
                if IPV4_RE.match(ip):
                    return ip
    except Exception:
        pass
    return ""


def resolve_domains(domains, workers=32):
    """并发 DoH 解析域名 -> A 记录（返回 {domain_lower: ip}，失败的缺省）。"""
    domains = [str(d or "").strip() for d in domains if str(d or "").strip()]
    if not domains:
        return {}
    out = {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for d, ip in zip(domains, ex.map(_doh_one, domains)):
            if ip:
                out[d.lower()] = ip
    return out


def _ipapi_batch(ips, timeout=20):
    body = json.dumps([{"query": ip} for ip in ips]).encode()
    req = urllib.request.Request(
        IPAPI_BATCH, data=body, headers={"Content-Type": "application/json"}
    )
    with _opener().open(req, timeout=timeout) as r:
        remaining = r.headers.get("X-Rl")
        ttl = r.headers.get("X-Ttl")
        data = json.loads(r.read().decode("utf8", errors="ignore"))
    return data if isinstance(data, list) else [], remaining, ttl


def lookup_ips(ips, log=print):
    """批量查 ip-api，返回 {ip: {cc, region, city, as}}；失败缺省。"""
    ips = list(dict.fromkeys(str(ip).strip() for ip in ips if IPV4_RE.match(str(ip or "").strip())))
    out = {}
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        data, remaining, ttl = [], None, None
        for attempt in range(2):
            try:
                data, remaining, ttl = _ipapi_batch(batch)
                break
            except Exception as exc:
                if attempt == 1:
                    log(f"[GEO][WARN] ip-api 查询失败({len(batch)} 个 IP): {exc}")
                else:
                    time.sleep(1.5)
        for item in data:
            ip = str(item.get("query") or "").strip()
            cc = str(item.get("countryCode") or "").strip().upper()
            if not ip or not cc:
                continue
            out[ip] = {
                "cc": cc,
                "region": item.get("regionName") or "",
                "city": item.get("city") or "",
                "as": item.get("as") or "",
            }
        # 免费版限速：剩余额度用完就等到重置，避免后续批次 429
        if remaining is not None and str(remaining).isdigit() and int(remaining) <= 1:
            if ttl is not None and str(ttl).isdigit():
                time.sleep(min(int(ttl), 60) + 1)
    return out


def resolve_geo(servers, workers=32, log=print):
    """解析一批 server（IP 或域名）的真实归属，返回 (geo_by_server, stat)。

    geo_by_server: {server: {cc, region, city, as, ip, domain}}
    stat: {servers, queried, domains, domains_resolved}
    未命中的 server 不出现在结果里（调用方保留原名）。
    """
    servers = list(dict.fromkeys(str(s or "").strip() for s in servers if str(s or "").strip()))
    stat = {"servers": len(servers), "queried": 0, "domains": 0, "domains_resolved": 0}

    # 1) 域名 -> IP（DoH，并发）
    need_dom = [s for s in servers if not IPV4_RE.match(s)]
    stat["domains"] = len(need_dom)
    resolved = resolve_domains(need_dom, workers=workers) if need_dom else {}
    stat["domains_resolved"] = len(resolved)

    # 2) 汇总 server -> IP
    ip_of = {}
    for s in servers:
        if IPV4_RE.match(s):
            ip_of[s] = s
        else:
            ip = resolved.get(s.lower())
            if ip:
                ip_of[s] = ip

    # 3) 批量查询 IP 归属（只查一次，不落缓存）
    need_ips = list(dict.fromkeys(ip_of.values()))
    stat["queried"] = len(need_ips)
    geo_of_ip = lookup_ips(need_ips, log=log) if need_ips else {}

    out = {}
    for s, ip in ip_of.items():
        g = geo_of_ip.get(ip)
        if not g or not g.get("cc"):
            continue
        out[s] = {
            "cc": str(g.get("cc") or "").upper(),
            "region": g.get("region") or "",
            "city": g.get("city") or "",
            "as": g.get("as") or "",
            "ip": ip,
            "domain": not bool(IPV4_RE.match(s)),
        }
    return out, stat
