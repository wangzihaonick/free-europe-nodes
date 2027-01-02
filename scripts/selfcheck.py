#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发布前自检：校验 clash.yaml 结构、协议白名单、地区过滤与策略组引用。

规则直接复用 update.py 的函数（同一套判定），不依赖调用方做任何判断。
只读检查，不修改文件。
用法: python selfcheck.py [clash.yaml 路径]
"""
import os
import re
import sys
from collections import Counter

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import update  # noqa: E402
import guard  # noqa: E402

# 短命名格式：[前缀测速标签] 国旗(2 个区域指示符)或 🌐 + 空格 + 中文地区 + 可选城市 + 可选 " #N"
# 测速备注由 speedtest.py 加在名字前缀：速度 19M（兼容旧格式 【还行 16.9M】 / 速度 19 兆 与旧后缀标签）
# 置顶时间占位虚拟节点（speedtest.py 写入，名字=生成时间）豁免命名规则
ADVISORY_LEGACY = "提示：免费节点，快慢不代表当前速度"
ADVISORY_PREFIX = "更新时间 "


def is_advisory(name):
    n = str(name or "")
    return n == ADVISORY_LEGACY or n.startswith(ADVISORY_PREFIX)
NAMING_RE = re.compile(
    r"^(?:【(?:纯净|欺诈)?\s*\d+】)?"
    r"(?:【(?:还行|快|一般|差)(?: \d+(?:\.\d+)?M)?】|【(?:速度\s*)?\d+(?:\.\d+)?\s*[M兆]】|【速度 \d+(?:\.\d+)? ?[M兆]】|速度 \d+(?:\.\d+)? ?[M兆] ?)?"
    r"(?:[\U0001F1E6-\U0001F1FF]{2}|\U0001F310) [^\s#]+(?: [^\s#]+)?(?: #\d+)?"
    r"(?: (?:【还行】|【快】|【一般】|【差】|⚡|🚶|🐢|🐌|❌|🔀|快|普通|低质量|差|不可用))?$"
)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else update.OUT
    errs = []
    try:
        with open(path, encoding="utf8") as f:
            raw_text = f.read()
    except Exception as exc:
        print(f"[SELFCHECK][FAIL] 读取失败 {path}: {exc}")
        return 1
    # 头部注释行（FlClash 模板生成约定）：被绕过 annotate_clash 的裸 dump 改坏即拦截
    if not raw_text.startswith("# 更新时间: "):
        errs.append("缺少首行『# 更新时间: ...（北京时间）』头部注释（疑似未经 annotate_clash 直接重写 clash.yaml）")
    try:
        doc = yaml.safe_load(raw_text) or {}
    except Exception as exc:
        print(f"[SELFCHECK][FAIL] 无法解析 {path}: {exc}")
        return 1
    if not isinstance(doc, dict):
        print("[SELFCHECK][FAIL] 顶层不是映射")
        return 1

    # 敏感信息闸门：个人信息 / 密钥 / Token / 私人链接一律拦截（不打印命中内容）
    leak = guard.scan_clash_text(raw_text, doc)
    if leak:
        for rule, where in leak[:20]:
            print(f"[SELFCHECK][FAIL] 敏感信息拦截: {rule} ({where})")
        print(f"[SELFCHECK][FAIL] 共 {len(leak)} 项敏感信息，禁止发布")
        return 1

    px = doc.get("proxies")
    if not isinstance(px, list) or not px:
        print("[SELFCHECK][FAIL] proxies 缺失或为空")
        return 1

    names = []
    type_count = Counter()
    for i, p in enumerate(px):
        if not isinstance(p, dict):
            errs.append(f"proxies[{i}] 不是映射")
            continue
        name = str(p.get("name") or "").strip()
        if not name:
            errs.append(f"proxies[{i}] 缺 name")
        elif not is_advisory(name) and not NAMING_RE.match(name):
            errs.append(f"节点名不符合统一格式: {name}")
        names.append(name)
        ptype = str(p.get("type") or "").lower()
        type_count[ptype] += 1
        if ptype not in update.ALLOWED_TYPES:
            errs.append(f"协议不在白名单: {name} type={ptype}")
        net = str(p.get("network") or "").strip().lower()
        if net not in update.ALLOWED_NETWORKS:
            errs.append(f"传输不在手机兼容白名单: {name} network={net}")
        if ptype == "openvpn":
            errs.append(f"含 openvpn 节点: {name}")
        if update.is_middle_east(p):
            errs.append(f"含中东节点: {name}")
        if update.is_mainland_china(p):
            errs.append(f"含中国大陆节点: {name}")
        srv = str(p.get("server") or "").strip()
        if not srv or srv.lower() in ("undefined", "null", "none"):
            errs.append(f"server 无效: {name}")
        try:
            port = int(p.get("port"))
            if not (0 < port < 65536):
                raise ValueError(port)
        except Exception:
            errs.append(f"port 无效: {name}")

    if len(set(names)) != len(names):
        dups = [n for n, c in Counter(names).items() if c > 1]
        errs.append(f"节点名重复: {dups[:5]}")

    groups = doc.get("proxy-groups")
    if not isinstance(groups, list) or not groups:
        errs.append("proxy-groups 缺失或为空")
        groups = []
    gnames = {
        str(g.get("name") or "")
        for g in groups
        if isinstance(g, dict)
    }
    for g in groups:
        if not isinstance(g, dict):
            errs.append("proxy-groups 中含非映射项")
            continue
        gn = str(g.get("name") or "")
        members = g.get("proxies")
        if not isinstance(members, list) or not members:
            errs.append(f"策略组为空: {gn}")
            continue
        for m in members:
            if m not in set(names) | gnames | {"DIRECT", "REJECT"}:
                errs.append(f"悬空引用: {gn} -> {m}")

    providers = doc.get("rule-providers")
    if providers is not None and not isinstance(providers, dict):
        errs.append("rule-providers 不是映射")
        providers = {}
    provider_names = set((providers or {}).keys())

    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        errs.append("rules 缺失或为空")
    else:
        # 新 FlClash 完整格式：rules 里的 RULE-SET 必须引用 rule-providers 中已定义的 provider（去广告/分流规则集）
        for idx, rule in enumerate(rules):
            parts = [x.strip() for x in str(rule or "").split(",")]
            if len(parts) >= 2 and parts[0].upper() == "RULE-SET":
                if len(parts) < 3 or not parts[1]:
                    errs.append(f"rules[{idx}] RULE-SET 格式不完整: {rule}")
                elif parts[1] not in provider_names:
                    errs.append(f"rules[{idx}] RULE-SET 引用了未定义的 rule-provider: {parts[1]}")
        last = str(rules[-1])
        if not last.startswith("MATCH,"):
            errs.append("rules 末条不是 MATCH")
        else:
            target = last.split(",", 1)[1].strip()
            if target not in gnames | set(names) | {"DIRECT"}:
                errs.append(f"MATCH 目标无效: {target}")

    if "dns" not in doc:
        errs.append("缺少 dns 段")

    if errs:
        for e in errs[:20]:
            print(f"[SELFCHECK][FAIL] {e}")
        print(f"[SELFCHECK][FAIL] 共 {len(errs)} 项")
        return 1

    group_counts = []
    for g in groups:
        if not isinstance(g, dict):
            continue
        members = g.get("proxies") or []
        if members:
            group_counts.append(f"{g.get('name')}:{len(members)}")
    type_summary = ",".join(f"{k}*{v}" for k, v in sorted(type_count.items()))
    print(
        f"[SELFCHECK][OK] nodes={len(px)} groups={len(groups)} "
        f"types={type_summary} size={os.path.getsize(path)}"
    )
    print("[SELFCHECK][OK] groups: " + " | ".join(group_counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
