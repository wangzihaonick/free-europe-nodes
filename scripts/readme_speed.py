#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把最新一次测速结果写入 README.md 的「最新测速结果」区块（幂等替换）。

用法:
  python3 readme_speed.py [speedtest-YYYY-MM-DD.json 路径]

默认取 logs/ 下最新的 speedtest-*.json。README 中由
<!-- SPEEDTEST:START --> ... <!-- SPEEDTEST:END --> 包裹，重复运行只替换该区块。
找不到 JSON 时不改 README，返回 0（不阻断发布）。
"""
import glob
import json
import os
import re
import sys
from collections import OrderedDict
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
LOGDIR = os.path.join(ROOT, "logs")
START = "<!-- SPEEDTEST:START -->"
END = "<!-- SPEEDTEST:END -->"

GROUP_ORDER = ["🇪🇺 欧洲组", "🇭🇰 香港组", "🇯🇵 日本组", "🇹🇼 台湾组", "🇺🇸 美国组", "🌐 其他组"]


def latest_json(explicit=None):
    if explicit:
        return explicit
    files = sorted(glob.glob(os.path.join(LOGDIR, "speedtest-*.json")))
    return files[-1] if files else None


def fmt_time(raw):
    raw = str(raw or "").strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw[:19], fmt).strftime("%Y-%m-%d %H:%M")
        except ValueError:
            continue
    return raw.replace("T", " ")[:16]


def build_block(data):
    raw_nodes = data.get("nodes") or []
    nodes = [n for n in raw_nodes if not n.get("dropped")]
    dropped = len(raw_nodes) - len(nodes)
    total = len(nodes)
    groups = OrderedDict()
    fastest = 0.0
    for n in nodes:
        g = str(n.get("group") or "未分组")
        groups.setdefault(g, []).append(n)
        try:
            fastest = max(fastest, float(n.get("mbps_avg") or 0.0))
        except (TypeError, ValueError):
            pass

    order = list(GROUP_ORDER) + [g for g in groups if g not in GROUP_ORDER]
    lines = [
        START,
        "## 最新测速结果",
        "",
        f"> 更新时间：{fmt_time(data.get('time'))}（北京时间）｜正式版真实节点 **{total}** 个"
        f"（已剔除超时/无响应 {dropped} 个）",
        "",
        "测速方式：本机每天 10:05 / 17:05 先 `workflow_dispatch` 主动触发云端收集（不等 GitHub cron 延迟）；"
        "云端只做抓源/去重/协议解析校验，**不做延迟筛选**（runner 出口与本机不同，延迟不可比），"
        "生成全量预览版 `clash-pre.yaml`；本机拿到后先做**本机延迟预筛**（≤2000ms、失败重试 1 次，"
        "每组按本机延迟保留前 50），再对留下的节点测三轮下载速度 + 测 Google / GitHub / X / 电报网页 四个目标的延迟；"
        "三轮下载均无数据的节点剔除、不写入正式版 `clash.yaml`。节点名前缀统一写 `【速度 XM】`（X=三轮平均下载 Mbps，≥10 取整、<10 保留一位小数），"
        "例如 `【速度 19M】🇳🇱 荷兰 阿姆斯特丹 #4`；排序按综合分 = 速度分 60% + 延迟分 40%"
        "（速度分 20Mbps 满分；延迟分按四个目标 TTFB 均值，500ms 满分、2500ms 0 分），"
        "节点列表与各分组内均按综合分从高到低排序。",
        "",
        "| 分组 | 节点数 | 最快 Mbps | 平均目标延迟 ms | 平均综合分 |",
        "|---|---|---|---|---|",
    ]
    for g in order:
        items = groups.get(g)
        if not items:
            continue
        sp = [float(n.get("mbps_avg") or 0.0) for n in items if float(n.get("mbps_avg") or 0.0) > 0]
        top = f"{max(sp):.1f}" if sp else "-"
        lat = [float(n.get("latency_ms")) for n in items if n.get("latency_ms") is not None]
        lat_txt = f"{sum(lat) / len(lat):.0f}" if lat else "-"
        sc = [float(n.get("score") or 0.0) for n in items]
        sc_txt = f"{sum(sc) / len(sc):.1f}" if sc else "-"
        lines.append(f"| {g} | {len(items)} | {top} | {lat_txt} | {sc_txt} |")
    lines += [
        "",
        f"最高均速 {fastest:.1f} Mbps；测速来自本机网络环境（与手机实际路径可能不同），仅供参考。",
        "",
        END,
    ]
    return "\n".join(lines)


def update_readme(readme_path, block):
    with open(readme_path, encoding="utf8") as f:
        text = f.read()
    pat = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
    if pat.search(text):
        new_text = pat.sub(lambda _m: block, text, count=1)
    else:
        anchor = "\n## 分组\n"
        if anchor in text:
            new_text = text.replace(anchor, "\n" + block + "\n" + anchor, 1)
        else:
            new_text = text.rstrip("\n") + "\n\n" + block + "\n"
    if new_text != text:
        with open(readme_path, "w", encoding="utf8") as f:
            f.write(new_text)
        return True
    return False


def main():
    arg = sys.argv[1] if len(sys.argv) > 1 else None
    path = latest_json(arg)
    if not path or not os.path.isfile(path):
        print("[README][SKIP] 未找到测速结果 JSON，README 不变")
        return 0
    try:
        with open(path, encoding="utf8") as f:
            data = json.load(f)
    except Exception as exc:
        print(f"[README][WARN] 解析 {os.path.basename(path)} 失败: {exc}")
        return 0
    if not data.get("nodes"):
        print("[README][SKIP] 测速 JSON 无节点记录，README 不变")
        return 0
    block = build_block(data)
    changed = update_readme(README, block)
    print(f"[README][OK] 最新测速结果已{'更新' if changed else '保持'}（来源 {os.path.basename(path)}，节点 {len(data['nodes'])}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
