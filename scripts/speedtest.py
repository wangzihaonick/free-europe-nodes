#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""节点下载速度实测（吞吐量，不是延迟）+ 测速备注标注。

流程：
1. 读取 clash.yaml 的 proxies，起一个临时 mihomo（每个节点绑一个本地 socks listener）。
2. 先用 Clash API 测一次 generate_204 延迟（毫秒）。
3. 每个节点经自己的 socks listener 真实下载固定字节（默认 4MB，Cloudflare __down），
   共跑 --rounds 轮（默认 3 轮），按 (总耗时 - 首字节时间) 算 Mbps。
4. 按均速（成功轮平均 Mbps，即分数）分档写备注（节点名前缀写成 【标签 均速M】）：
   - 均速 >= --fast-mbps (默认 10)             -> 「【还行 xx.xM】」
   - 所有轮均无数据（超时/无响应）             -> 直接剔除，不写入正式版（--no-drop-timeout 可关闭）
   - 均速 < --low-mbps (默认 3)               -> 「【差 xx.xM】」
   - 其余（3 <= 均速 < 10）                    -> 「【一般 xx.xM】」
   - 标签完全由分数决定：分数降序即 还行 -> 一般 -> 差；节点列表与各 proxy-groups 成员均按均速分数从高到低排序
5. 默认把备注写回 clash.yaml（节点名与 proxy-groups 里的引用同步改，超时节点移除，全空的分区组一并移除），
   写盘前过 guard，连接参数不变；节点与分组按均速分数从高到低排序。--no-annotate 只测速不改文件。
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
TAG_FAST, TAG_NORMAL, TAG_BAD = "【还行】", "【一般】", "【差】"
TAG_ORDER = (TAG_FAST, TAG_NORMAL, TAG_BAD)
TAG_RANK = {TAG_FAST: 0, TAG_NORMAL: 1, TAG_BAD: 2}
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


TAG_PREFIX_RE = re.compile(r"^【(?:还行|一般|差|快)(?:\s+\d+(?:\.\d+)?M)?】\s*")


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


def classify(samples, fast_mbps, low_mbps, bad_mbps=0.0):
    """按均速（成功轮平均 Mbps）分档：>= fast_mbps 还行；< low_mbps 差；其余一般。无成功轮 -> 差（会被剔除）。"""
    oks = [s["mbps"] for s in samples if s.get("ok")]
    if not oks:
        return TAG_BAD
    avg = sum(oks) / len(oks)
    if avg >= fast_mbps:
        return TAG_FAST
    if avg < low_mbps:
        return TAG_BAD
    return TAG_NORMAL


def annotate_clash(path, tag_by_name, avg_by_name, drop_names=None):
    """改名（标签前缀）、排序、剔除超时节点并同步 proxy-groups 引用，置顶提示虚拟节点；不删保留节点、不改连接字段。写盘前过 guard。"""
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
        tag = tag_by_name.get(old, "")
        avg = float(avg_by_name.get(old, 0.0) or 0.0)
        if tag:
            inner = str(tag).strip("【】")
            new = f"【{inner} {avg:.1f}M】{base}"
        else:
            new = base
        mapping[old] = new
    if len(set(mapping.values())) != len(mapping):
        raise RuntimeError("标注后节点名出现重复，拒绝写入")

    def sort_key(item):
        # 按分数（成功轮均速 Mbps）从高到低排序；同分按标签、名字稳定排序
        p, new, tag, avg = item
        return (-float(avg or 0), TAG_RANK.get(tag, 9), new)

    items = []
    for p in proxies:
        old = str(p.get("name") or "")
        tag = tag_by_name.get(old, "")
        new = mapping[old]
        avg = avg_by_name.get(old, 0.0)
        p["name"] = new
        items.append((p, new, tag, avg))
    items.sort(key=sort_key)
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
        f"# 节点数: {len(items)} | 排除 openvpn / reality / 中国大陆 / 中东 | 本机 mihomo 下载测速（{TAG_FAST}/{TAG_NORMAL}/{TAG_BAD}），"
        f"超时/无响应节点已剔除（剔除 {dropped_present} 个） | 分组: "
        + " / ".join(
            f"{g.get('name')}:{len([m for m in (g.get('proxies') or []) if not is_advisory(m)])}"
            for g in new_groups if str(g.get("name") or "") != "🚀 总出口"
        )
    )
    header.append("# 测速备注(三轮下载测速，节点名前缀标【标签 均速M】=分数): 【还行】均速>=10Mbps / 【一般】均速3-10Mbps / 【差】均速<3Mbps；三轮均无数据节点已剔除；节点列表与各分组内按均速从高到低排序")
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
    return changed, len(doc["proxies"]), dropped_present


def main():
    ap = argparse.ArgumentParser(description="mihomo 节点下载速度实测 + 备注标注")
    ap.add_argument("--config", default=CONFIG, help="clash.yaml 路径")
    ap.add_argument("--bytes", type=int, default=4_000_000, help="单节点单轮下载字节数")
    ap.add_argument("--timeout", type=int, default=15, help="单节点单轮下载超时（秒）")
    ap.add_argument("--concurrency", type=int, default=5, help="并发节点数")
    ap.add_argument("--rounds", type=int, default=3, help="测速轮数（默认 3；全部轮次无数据才剔除）")
    ap.add_argument("--delay-workers", type=int, default=32, help="延迟测试并发")
    ap.add_argument("--fast-mbps", type=float, default=10.0, help="【还行】阈值（Mbps，均速）")
    ap.add_argument("--low-mbps", type=float, default=3.0, help="【差】阈值（Mbps）")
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
    with tempfile.TemporaryDirectory(prefix="mihomo-speed-") as tmpdir:
        proc, api, ports = start_mihomo(clash_bin, proxies, tmpdir)
        try:
            delays = {}
            with ThreadPoolExecutor(max_workers=args.delay_workers) as ex:
                futs = {ex.submit(measure_delay, api, n): n for n in names}
                for fut in as_completed(futs):
                    delays[futs[fut]] = fut.result()
            alive = [n for n in names if delays.get(n) is not None]
            print(f"[INFO] 延迟可达 {len(alive)} / {len(names)}")

            for rnd in range(1, rounds + 1):
                done = 0
                with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as ex:
                    futs = {ex.submit(measure_speed, ports[n], n, args.bytes, args.timeout): n for n in names}
                    for fut in as_completed(futs):
                        n, res = fut.result()
                        res["round"] = rnd
                        results[n].append(res)
                        done += 1
                        if done % 20 == 0 or done == len(names):
                            print(f"[INFO] 第 {rnd}/{rounds} 轮进度 {done}/{len(names)} ({time.time()-t_start:.0f}s)", flush=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    drop = set()
    if args.drop_timeout:
        # 超时/无响应节点：所有轮次下载均无数据（0 字节/连不上）才剔除，不写入正式版。
        # 不再单看延迟：实测存在延迟测试 None、但后续轮次能下载的抖动节点，不能在延迟阶段直接判死
        drop = {n for n in names if not any(s.get("ok") for s in results[n])}

    rows = []
    for n in names:
        samples = results[n]
        oks = [s["mbps"] for s in samples if s.get("ok")]
        avg = round(sum(oks) / len(oks), 2) if oks else 0.0
        tag = classify(samples, args.fast_mbps, args.low_mbps)
        rows.append({
            "name": n,
            "group": gmap.get(n, "?"),
            "delay_ms": delays.get(n),
            "rounds": [{"ok": s.get("ok", False), "mbps": s.get("mbps", 0.0),
                        "secs": s.get("secs", 0), "note": s.get("note", "")} for s in samples],
            "mbps_avg": avg,
            "tag": tag,
            "dropped": n in drop,
        })
    rows.sort(key=lambda x: (-x["mbps_avg"], x["name"]))

    ok_cnt = sum(1 for r in rows if any(s["ok"] for s in r["rounds"]))
    print(f"\n=== 速度清单（{rounds} 轮均值 Mbps，高→低）===")
    print(f"{'#':>2} {'均值Mbps':>8} {'各轮Mbps':>12} {'延迟ms':>6}  {'节点':<30} {'备注':<6}")
    for i, r in enumerate(rows, 1):
        dly = "-" if r["delay_ms"] is None else str(r["delay_ms"])
        per = "/".join(f"{s['mbps']:.1f}" if s["ok"] else "0" for s in r["rounds"])
        print(f"{i:>2} {r['mbps_avg']:>8.2f} {per:>12} {dly:>6}  {r['name']:<30} {r['tag']:<6}")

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
        fast = sum(1 for r in items if r["tag"] == TAG_FAST)
        print(f"{g}: 节点 {len(items)} | 有响应 {len(speeds)} | 均值中位 {med:.2f} | 最快 {speeds[0]:.2f} | 【还行】{fast}")

    tag_counts = {t: sum(1 for r in rows if r["tag"] == t and not r.get("dropped")) for t in TAG_ORDER}
    print("\n=== 备注统计 ===")
    print(" | ".join(f"{t}:{c}" for t, c in tag_counts.items()) + f" | 剔除超时:{len(drop)}")

    fake = [r for r in rows if r["delay_ms"] is not None and r["delay_ms"] < 1000
            and r["mbps_avg"] < args.low_mbps and r["tag"] != TAG_BAD]
    if fake:
        print(f"\n=== 延迟 <1000ms 但速度 <{args.low_mbps}Mbps（{len(fake)} 个）===")
        for r in fake:
            print(f"  延迟 {r['delay_ms']}ms | 均值 {r['mbps_avg']:.2f} | {r['tag']} | {r['name']}")

    changed = None
    dropped_n = 0
    if not args.no_annotate:
        tag_by_name = {r["name"]: r["tag"] for r in rows if not r.get("dropped")}
        avg_by_name = {r["name"]: r["mbps_avg"] for r in rows if not r.get("dropped")}
        changed, total, dropped_n = annotate_clash(args.config, tag_by_name, avg_by_name, drop_names=drop)
        print(f"\n[ANNOTATE] clash.yaml 已更新: 改名 {changed} / 正式版总节点 {total}（含1个置顶时间节点）/ 剔除超时 {dropped_n}，已按标签与速度排序")

    json_path = args.json or os.path.join(ROOT, "logs", f"speedtest-{datetime.now().strftime('%Y-%m-%d')}.json")
    try:
        os.makedirs(os.path.dirname(json_path), exist_ok=True)
        with open(json_path, "w", encoding="utf8") as f:
            json.dump({"time": datetime.now().isoformat(timespec="seconds"),
                       "fast_mbps": args.fast_mbps, "low_mbps": args.low_mbps,
                       "rounds": rounds, "dropped": len(drop), "nodes": rows}, f, ensure_ascii=False, indent=2)
        print(f"[INFO] 明细已写入 {os.path.relpath(json_path, ROOT)}")
    except Exception as exc:
        print(f"[WARN] 写 JSON 失败: {exc}")

    print(f"\n[SUMMARY] total={len(rows)} ok={ok_cnt} fail={len(rows)-ok_cnt} dropped={len(drop)} "
          f"fast={tag_counts[TAG_FAST]} normal={tag_counts[TAG_NORMAL]} "
          f"bad={tag_counts[TAG_BAD]} elapsed={time.time()-t_start:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
