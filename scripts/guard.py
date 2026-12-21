#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发布前敏感信息闸门：拦截个人信息、密钥、Token、私人订阅链接。

检查范围：
- 文本规则：本机用户目录路径、邮箱、手机号、GitHub/云厂商/模型 API 等 token、私钥、JWT、带凭证的 URL 参数
- clash.yaml 结构规则（仅针对 Clash 配置）：
  * 禁止顶层出现 secret / authentication / tls-key / proxy-providers 等字段
  * rule-providers 仅允许公开规则集的精确 URL 前缀（拒绝私人订阅链接）；proxy-providers 一律禁止
  * 除 proxies 内必要的公开节点连接字段（password / uuid / username）外，禁止其它敏感字段
  * URL 域名必须在白名单（DNS / 健康检查 / 公开规则集 / 图标 / geo 数据源）内

说明：clash.yaml 里 proxies 节点的 password/uuid 是公开免费源节点自身的连接凭据，
是订阅可用所必需、本来就公开的数据，不是个人密钥；只允许出现在 proxies 内。
命中时只报告文件、行号、规则名，不回显命中内容。

用法:
  python3 guard.py FILE [FILE ...]     # 检查指定文件
  python3 guard.py --repo              # 检查仓库中所有会被发布的文件
"""
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# ---------------- 文本规则 ----------------

TEXT_RULES = [
    ("个人路径.home", re.compile(
        r"(?<![A-Za-z0-9._-])(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\\\s\"']+)"
    )),
    ("个人信息.邮箱", re.compile(
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"
    )),
    ("个人信息.手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("密钥.GitHubToken", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
    )),
    ("密钥.私钥", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("密钥.AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("密钥.GoogleAPI", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("密钥.OpenAI风格", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("密钥.Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("密钥.GitLab", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("密钥.JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("密钥.Bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("凭证.URL参数", re.compile(
        r"(?i)[?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|pwd|auth|signature)=[^&\s\"']+"
    )),
]

# ---------------- clash.yaml 结构规则 ----------------

FORBIDDEN_TOP_KEYS = {
    "secret", "authentication", "proxy-providers",
    "tls-cert", "tls-key", "external-controller-tls",
}
SENSITIVE_OUTSIDE_PROXIES = {
    "password", "passwd", "secret", "token", "access-token", "access_token",
    "api-key", "api_key", "apikey", "private-key", "private_key",
    "pre-shared-key", "pre_shared_key", "uuid", "credential", "credentials",
    "auth", "authentication",
}
FORBIDDEN_IN_PROXY_KEYS = {
    "private-key", "private_key", "pre-shared-key", "pre_shared_key",
    "token", "secret", "api-key", "api_key", "apikey", "credential",
    "credentials",
}
ALLOWED_URL_HOSTS = {
    "doh.pub", "dns.alidns.com", "cloudflare-dns.com", "dns.google",
    "www.gstatic.com",
}
# 公开规则/图标/geo 数据源的精确前缀白名单（不放开同域名的任意路径）
ALLOWED_URL_PREFIXES = (
    "https://cdn.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/",
    "https://cdn.jsdelivr.net/gh/Aethersailor/Custom_OpenClash_Rules@main/rule/",
    "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/",
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/",
)
URL_RE = re.compile(r"https?://[^\s\"'<>]+")


def _norm(key):
    return str(key).strip().lower().replace("_", "_")


def _scan_value_paths(obj, prefix, errors, allow_proxy_creds=False):
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            path = f"{prefix}.{kl}" if prefix else kl
            if allow_proxy_creds:
                if kl in FORBIDDEN_IN_PROXY_KEYS and v not in (None, "", False):
                    errors.append(("配置.节点敏感字段", f"{path}"))
            else:
                if kl in SENSITIVE_OUTSIDE_PROXIES and v not in (None, "", False):
                    errors.append(("配置.敏感字段", f"{path}"))
            _scan_value_paths(v, path, errors, allow_proxy_creds)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _scan_value_paths(item, f"{prefix}[{i}]", errors, allow_proxy_creds)


def scan_yaml_structure(doc):
    """仅用于 Clash 配置：结构层敏感字段/URL 校验。返回 [(rule, detail)]。"""
    errors = []
    if not isinstance(doc, dict):
        return errors
    for k in doc.keys():
        kl = str(k).strip().lower()
        if kl in FORBIDDEN_TOP_KEYS:
            errors.append(("配置.禁止顶层字段", kl))
    for k, v in doc.items():
        kl = str(k).strip().lower()
        if kl == "proxies":
            if isinstance(v, list):
                for i, p in enumerate(v):
                    if isinstance(p, dict):
                        for pk, pv in p.items():
                            pkl = str(pk).strip().lower()
                            if pkl in FORBIDDEN_IN_PROXY_KEYS and pv not in (None, "", False):
                                errors.append(("配置.节点敏感字段", f"proxies[{i}].{pkl}"))
            continue
        _scan_value_paths(v, kl, errors, allow_proxy_creds=False)

    # URL 域名白名单（覆盖所有字符串；仅允许内置 DNS / 健康检查域名）
    def walk_urls(o):
        if isinstance(o, dict):
            for v in o.values():
                walk_urls(v)
        elif isinstance(o, list):
            for v in o:
                walk_urls(v)
        elif isinstance(o, str):
            for m in URL_RE.finditer(o):
                u = m.group(0).rstrip("),;")
                try:
                    host = (urllib.parse.urlsplit(u).hostname or "").lower()
                except Exception:
                    host = ""
                if host and host not in ALLOWED_URL_HOSTS and not any(
                    u.startswith(pre) for pre in ALLOWED_URL_PREFIXES
                ):
                    errors.append(("配置.未知URL域名", host))

    for k, v in doc.items():
        if str(k).strip().lower() == "proxy-providers":
            continue
        walk_urls(v)
    return errors


def _proxy_strings(doc):
    """收集 doc.proxies 内所有字符串叶子（公开节点字段，如 ws 的 path 值）。"""
    out = []

    def walk(o):
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            out.append(o)

    if isinstance(doc, dict):
        for p in doc.get("proxies") or []:
            walk(p)
    return out


def scan_text(text, filename="", doc=None):
    """扫描文本中的个人信息/密钥特征，返回 [(rule, line_no)]。
    doc 提供时：命中串若出现在代理节点公开字段里（如节点 ws 的 path 值），
    属公开节点参数而非本机个人路径，豁免「个人路径.home」。"""
    exempt = _proxy_strings(doc) if doc is not None else []
    hits = []
    for idx, line in enumerate(text.splitlines(), 1):
        for rule, pat in TEXT_RULES:
            m = pat.search(line)
            if not m:
                continue
            if rule == "个人路径.home" and exempt:
                frag = m.group(0)
                if any(frag in s for s in exempt):
                    continue
            hits.append((rule, idx))
    return hits


def scan_clash_text(text, doc=None):
    """扫描 Clash 配置文本 + 已解析的 doc 结构。返回 [(rule, line_no_or_detail)]。"""
    hits = [(rule, line) for rule, line in scan_text(text, doc=doc)]
    if doc is not None:
        for rule, detail in scan_yaml_structure(doc):
            hits.append((rule, detail))
    return hits


def scan_file(path, clash_mode=None):
    """扫描单个文件。clash_mode=None 时按文件名 clash*.yaml 自动判断。"""
    try:
        with open(path, encoding="utf8", errors="strict") as f:
            text = f.read()
    except Exception as exc:
        return [("无法读取", str(exc))]
    if clash_mode is None:
        clash_mode = os.path.basename(path).startswith("clash") and path.endswith((".yaml", ".yml"))
    doc = None
    if clash_mode:
        try:
            import yaml
            doc = yaml.safe_load(text)
        except Exception:
            doc = None
    hits = scan_text(text, doc=doc)
    if doc is not None:
        for rule, detail in scan_yaml_structure(doc):
            hits.append((rule, detail))
    return hits


def repo_publish_files():
    files = [
        os.path.join(ROOT, "clash.yaml"),
        os.path.join(ROOT, "clash-pre.yaml"),
        os.path.join(ROOT, "README.md"),
        os.path.join(ROOT, "sources.json"),
        os.path.join(ROOT, "legacy.yaml"),
        os.path.join(ROOT, ".github", "workflows", "update.yml"),
    ]
    sdir = os.path.join(ROOT, "scripts")
    if os.path.isdir(sdir):
        for name in sorted(os.listdir(sdir)):
            if name.endswith((".py", ".sh")):
                files.append(os.path.join(sdir, name))
    return [p for p in files if os.path.isfile(p)]


def report(path, hits):
    base = os.path.relpath(path, ROOT) if os.path.abspath(path).startswith(ROOT) else path
    if not hits:
        print(f"[GUARD][OK] {base}")
        return 0
    for rule, where in hits[:20]:
        print(f"[GUARD][FAIL] {base} | {rule} | {where}")
    if len(hits) > 20:
        print(f"[GUARD][FAIL] {base} | 另有 {len(hits) - 20} 项未列出")
    return 1


def main(argv):
    repo_mode = "--repo" in argv
    args = [a for a in argv[1:] if a != "--repo"]
    if repo_mode and not args:
        files = repo_publish_files()
    elif args:
        files = args
    else:
        print(__doc__.strip())
        return 2

    bad = 0
    for p in files:
        if not os.path.isfile(p):
            print(f"[GUARD][FAIL] 文件不存在: {p}")
            bad = 1
            continue
        bad |= report(p, scan_file(p))
    if bad:
        print(f"[GUARD][FAIL] 共 {len(files)} 个文件，存在敏感信息，禁止上传云端")
        return 1
    print(f"[GUARD][OK] 共 {len(files)} 个文件，未发现个人信息/密钥/Token")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
