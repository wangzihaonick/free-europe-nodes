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

# FlClash 模板口径的地区组顺序（与 scripts/flclash_template.yaml 一致）
GROUP_ORDER = ["🇭🇰 香港节点", "🇹🇼 台湾节点", "🇺🇸 美国节点", "🇯🇵 日本节点",
               "🇸🇬 新加坡节点", "🇪🇺 欧洲节点", "🌍 其他节点"]
# 兼容历史 speedtest JSON 里的旧版组名（🇪🇺 欧洲组 …）与 GEO 校正前分组
GROUP_ALIASES = {
    "🇪🇺 欧洲组": "🇪🇺 欧洲节点",
    "🇭🇰 香港组": "🇭🇰 香港节点",
    "🇹🇼 台湾组": "🇹🇼 台湾节点",
    "🇯🇵 日本组": "🇯🇵 日本节点",
    "🇺🇸 美国组": "🇺🇸 美国节点",
    "🌐 其他组": "🌍 其他节点",
}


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
        g = GROUP_ALIASES.get(g, g)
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
        f"> 更新时间：{fmt_time(data.get('time'))}（北京时间）｜节点 **{total}** 个",
        "",
        "| 分组 | 节点数 | 最快 Mbps | 平均延迟 ms | 平均分 |",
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
