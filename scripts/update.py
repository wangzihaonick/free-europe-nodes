#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""免费节点：抓取公开 Clash 源 -> 过滤有效节点（全地区） -> 去重 -> mihomo 实测延迟 -> 分组生成 clash.yaml。

设计约束：
- 输出路径固定为仓库根目录 clash.yaml（链接不变，内容每日覆盖）
- 严格排除 openvpn（FlClash/mihomo 内核校验证书会报 UnsupportedCertVersion）
- 严格排除 reality 协议节点（reality-opts）
- 排除中国大陆节点与中东节点（香港/台湾保留在各自分组）
- 抓取源顺序：先走本机代理（LOCAL_PROXY，默认 127.0.0.1:7890）→ ghfast.top 加速镜像 → 直连 raw（jsDelivr 最后兜底）
- 云端不做延迟筛选（runner 出口与本机不同，延迟不可比）：只做协议解析校验 + 剔除未知地区 + 同 server 去重，快节点去留交本机实测
- 分组：总出口（第一成员=♻️ 自动选择，全节点自动选延迟最低）→ 欧洲 / 香港 / 台湾 / 日本 / 美国 / 其他（Master 2026-12-21 定序）
- 所有节点名统一为短名「国旗 + 中文地区（+ 城市）」（如 🇧🇪 比利时、🇯🇵 日本 东京），重名追加 #2/#3（云端已剔除识别不出地区的节点）；速度标签由 speedtest.py 加在名字最前面（如 【还行】🇧🇪 比利时）
- 不内嵌任何个人 FlClash 配置或 secret
- 任一源失败不影响其他源；节点全空时非 0 退出，避免发布空配置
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
from datetime import datetime, timezone

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = os.path.join(ROOT, "sources.json")
OUT = os.path.join(ROOT, "clash.yaml")
HEALTH_URL = "http://www.gstatic.com/generate_204"
GROUP_OUT = "🚀 总出口"
GROUP_AUTO = "♻️ 自动选择"

# 本地可选配置（Python 路径、内核路径等）放 .env.local，仅本机保留、不入库/不上传；
# GitHub Actions 用 --clash-bin 或 PATH 里的 mihomo
def load_local_env():
    path = os.path.join(ROOT, ".env.local")
    if not os.path.isfile(path):
        return
    try:
        with open(path, encoding="utf8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass

# 允许的节点协议；openvpn 明确不在白名单内
ALLOWED_TYPES = {
    "ss", "ssr", "vmess", "vless", "trojan",
    "hysteria", "hysteria2", "tuic", "anytls",
    "socks5", "http",
}

REGION_ORDER = ["eu", "hk", "tw", "jp", "us", "other"]
REGION_GROUPS = OrderedDict([
    ("eu", "🇪🇺 欧洲组"),
    ("hk", "🇭🇰 香港组"),
    ("tw", "🇹🇼 台湾组"),
    ("jp", "🇯🇵 日本组"),
    ("us", "🇺🇸 美国组"),
    ("other", "🌐 其他组"),
])

# 欧洲国家/地区 ISO 码（含 EEA、英国、巴尔干、东欧）
EU_CODES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
    "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
    "PL", "PT", "RO", "SK", "SI", "ES", "SE",
    "GB", "UK", "CH", "NO", "IS", "LI", "AD", "MC", "SM", "VA",
    "AL", "BA", "ME", "MK", "RS", "MD", "UA", "BY", "RU",
}

EU_WORDS_CN = [
    "荷兰", "德国", "意大利", "法国", "英国", "瑞士", "瑞典", "波兰", "西班牙",
    "葡萄牙", "奥地利", "比利时", "捷克", "罗马尼亚", "芬兰", "挪威", "丹麦",
    "爱尔兰", "卢森堡", "希腊", "匈牙利", "保加利亚", "斯洛伐克", "斯洛文尼亚",
    "克罗地亚", "塞尔维亚", "爱沙尼亚", "拉脱维亚", "立陶宛", "冰岛", "摩尔多瓦",
    "乌克兰", "白俄罗斯", "阿尔巴尼亚", "波黑", "黑山", "北马其顿", "马耳他",
    "塞浦路斯", "俄罗斯", "欧洲", "欧盟",
    "米兰", "法兰克福", "阿姆斯特丹", "哈勒姆", "纽伦堡", "慕尼黑", "柏林",
    "巴黎", "伦敦", "苏黎世", "斯德哥尔摩", "华沙", "马德里", "里斯本",
    "维也纳", "布鲁塞尔", "布拉格", "布加勒斯特", "赫尔辛基", "奥斯陆",
    "哥本哈根", "都柏林", "雅典", "布达佩斯", "索菲亚", "基辅", "莫斯科",
]

EU_WORDS_EN = [
    "netherlands", "holland", "amsterdam", "haarlem", "germany", "frankfurt",
    "nuremberg", "berlin", "munich", "italy", "milan", "france", "paris",
    "united kingdom", "london", "switzerland", "zurich", "sweden", "stockholm",
    "poland", "warsaw", "spain", "madrid", "portugal", "lisbon", "austria",
    "vienna", "belgium", "brussels", "czech", "prague", "romania", "bucharest",
    "finland", "helsinki", "norway", "oslo", "denmark", "copenhagen",
    "ireland", "dublin", "luxembourg", "greece", "athens", "hungary",
    "budapest", "bulgaria", "sofia", "slovakia", "slovenia", "croatia",
    "serbia", "estonia", "latvia", "lithuania", "iceland", "moldova",
    "ukraine", "belarus", "russia", "moscow", "europe",
]

HK_WORDS = ["香港", "港", "hong kong", "hongkong", "hkg"]
JP_WORDS = ["日本", "东京", "东京都", "大阪", "名古屋", "japan", "tokyo", "osaka", "jpn"]
TW_WORDS = ["台湾", "台灣", "台北", "新北", "台中", "高雄", "taiwan", "taipei", "twn"]
US_WORDS = [
    "美国", "美國", "洛杉矶", "硅谷", "圣何塞", "纽约", "西雅图", "芝加哥", "达拉斯",
    "迈阿密", "凤凰城", "华盛顿", "亚特兰大", "波士顿", "拉斯维加斯", "波特兰",
    "united states", "america", "los angeles", "san jose", "silicon valley",
    "new york", "seattle", "chicago", "dallas", "miami", "phoenix",
    "washington", "atlanta", "boston", "las vegas", "portland", "ashburn",
]

INFO_NAME_RE = re.compile(r"剩余|到期|过期|官网|最新网址|流量[:：]|套餐|距离下次|重置")
CODE_TOKEN_RE = re.compile(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])")

# 中东国家/地区 ISO 码（含土耳其、埃及）
ME_CODES = {
    "AE", "SA", "QA", "KW", "BH", "OM", "YE", "JO", "LB", "SY",
    "IQ", "IR", "IL", "PS", "TR", "EG",
}
ME_WORDS_CN = [
    "中东", "迪拜", "阿联酋", "沙特", "利雅得", "卡塔尔", "多哈", "科威特",
    "阿曼", "巴林", "以色列", "特拉维夫", "耶路撒冷", "伊朗", "德黑兰",
    "伊拉克", "巴格达", "约旦", "安曼", "黎巴嫩", "贝鲁特", "叙利亚",
    "大马士革", "土耳其", "伊斯坦布尔", "安卡拉", "埃及", "开罗", "也门",
    "巴勒斯坦", "加沙",
]
ME_WORDS_EN = [
    "middle east", "dubai", "emirates", "uae", "abu dhabi", "saudi", "riyadh",
    "qatar", "doha", "kuwait", "bahrain", "oman", "muscat", "israel",
    "tel aviv", "jerusalem", "iran", "tehran", "iraq", "baghdad", "jordan",
    "amman", "lebanon", "beirut", "syria", "damascus", "turkey", "turkiye",
    "türkiye", "istanbul", "ankara", "egypt", "cairo", "yemen", "palestine",
    "gaza",
]

# 中国大陆 / 澳门（港澳台中的香港、台湾分组保留；大陆与澳门视为中国节点剔除）
CN_CODES = {"CN", "MO"}
CN_WORDS_CN = [
    "中国", "大陆", "国内", "回国", "北京", "上海", "广州", "深圳", "杭州", "成都",
    "重庆", "武汉", "南京", "西安", "天津", "苏州", "郑州", "长沙", "青岛", "厦门",
    "福州", "昆明", "贵阳", "南宁", "海口", "哈尔滨", "长春", "沈阳", "大连",
    "石家庄", "太原", "合肥", "南昌", "济南", "兰州", "西宁", "银川", "乌鲁木齐",
    "呼和浩特", "拉萨", "佛山", "东莞", "宁波", "无锡", "常州", "徐州", "温州",
    "珠海", "泉州", "潍坊", "烟台", "洛阳", "澳门", "澳門",
]
CN_WORDS_EN = [
    "china", "mainland", "beijing", "shanghai", "guangzhou", "shenzhen",
    "hangzhou", "chengdu", "chongqing", "wuhan", "nanjing", "xian", "tianjin",
    "suzhou", "qingdao", "macau", "macao",
]

# ISO 3166-1 alpha-2 -> 中文国家/地区名（用于把英文+数字节点名改成可读名称）
COUNTRY_CN = {
    # 欧洲
    "AT": "奥地利", "BE": "比利时", "BG": "保加利亚", "HR": "克罗地亚", "CY": "塞浦路斯",
    "CZ": "捷克", "DK": "丹麦", "EE": "爱沙尼亚", "FI": "芬兰", "FR": "法国",
    "DE": "德国", "GR": "希腊", "HU": "匈牙利", "IE": "爱尔兰", "IT": "意大利",
    "LV": "拉脱维亚", "LT": "立陶宛", "LU": "卢森堡", "MT": "马耳他", "NL": "荷兰",
    "PL": "波兰", "PT": "葡萄牙", "RO": "罗马尼亚", "SK": "斯洛伐克", "SI": "斯洛文尼亚",
    "ES": "西班牙", "SE": "瑞典", "GB": "英国", "UK": "英国", "CH": "瑞士",
    "NO": "挪威", "IS": "冰岛", "LI": "列支敦士登", "AD": "安道尔", "MC": "摩纳哥",
    "SM": "圣马力诺", "VA": "梵蒂冈", "AL": "阿尔巴尼亚", "BA": "波黑", "ME": "黑山",
    "MK": "北马其顿", "RS": "塞尔维亚", "MD": "摩尔多瓦", "UA": "乌克兰", "BY": "白俄罗斯",
    "RU": "俄罗斯", "EU": "欧洲",
    # 东亚/东南亚/南亚/中亚
    "CN": "中国", "HK": "香港", "TW": "台湾", "MO": "澳门", "JP": "日本",
    "KR": "韩国", "KP": "朝鲜", "SG": "新加坡", "MY": "马来西亚", "TH": "泰国",
    "VN": "越南", "ID": "印度尼西亚", "PH": "菲律宾", "IN": "印度", "PK": "巴基斯坦",
    "BD": "孟加拉国", "LK": "斯里兰卡", "NP": "尼泊尔", "KH": "柬埔寨", "LA": "老挝",
    "MM": "缅甸", "MN": "蒙古", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "TJ": "塔吉克斯坦", "KG": "吉尔吉斯斯坦", "TM": "土库曼斯坦", "AZ": "阿塞拜疆",
    "GE": "格鲁吉亚", "AM": "亚美尼亚", "AF": "阿富汗",
    # 中东/北非
    "AE": "阿联酋", "SA": "沙特", "QA": "卡塔尔", "KW": "科威特", "BH": "巴林",
    "OM": "阿曼", "YE": "也门", "JO": "约旦", "LB": "黎巴嫩", "SY": "叙利亚",
    "IQ": "伊拉克", "IR": "伊朗", "IL": "以色列", "PS": "巴勒斯坦", "TR": "土耳其",
    "EG": "埃及", "MA": "摩洛哥", "DZ": "阿尔及利亚", "TN": "突尼斯", "LY": "利比亚",
    # 美洲
    "US": "美国", "CA": "加拿大", "MX": "墨西哥", "BR": "巴西", "AR": "阿根廷",
    "CL": "智利", "CO": "哥伦比亚", "PE": "秘鲁", "VE": "委内瑞拉", "EC": "厄瓜多尔",
    "UY": "乌拉圭", "PY": "巴拉圭", "BO": "玻利维亚",
    # 大洋洲/非洲
    "AU": "澳大利亚", "NZ": "新西兰", "ZA": "南非", "NG": "尼日利亚", "KE": "肯尼亚",
    "ET": "埃塞俄比亚", "GH": "加纳", "TZ": "坦桑尼亚",
}

# ISO alpha-2 -> alpha-3（用于统一命名 "🇧🇪 比利时 | BEL"）
ALPHA3 = {
    "AT": "AUT", "BE": "BEL", "BG": "BGR", "HR": "HRV", "CY": "CYP", "CZ": "CZE",
    "DK": "DNK", "EE": "EST", "FI": "FIN", "FR": "FRA", "DE": "DEU", "GR": "GRC",
    "HU": "HUN", "IE": "IRL", "IT": "ITA", "LV": "LVA", "LT": "LTU", "LU": "LUX",
    "MT": "MLT", "NL": "NLD", "PL": "POL", "PT": "PRT", "RO": "ROU", "SK": "SVK",
    "SI": "SVN", "ES": "ESP", "SE": "SWE", "GB": "GBR", "CH": "CHE", "NO": "NOR",
    "IS": "ISL", "LI": "LIE", "AD": "AND", "MC": "MCO", "SM": "SMR", "VA": "VAT",
    "AL": "ALB", "BA": "BIH", "ME": "MNE", "MK": "MKD", "RS": "SRB", "MD": "MDA",
    "UA": "UKR", "BY": "BLR", "RU": "RUS", "EU": "EUR",
    "CN": "CHN", "HK": "HKG", "TW": "TWN", "MO": "MAC", "JP": "JPN", "KR": "KOR",
    "KP": "PRK", "SG": "SGP", "MY": "MYS", "TH": "THA", "VN": "VNM", "ID": "IDN",
    "PH": "PHL", "IN": "IND", "PK": "PAK", "BD": "BGD", "LK": "LKA", "NP": "NPL",
    "KH": "KHM", "LA": "LAO", "MM": "MMR", "MN": "MNG", "KZ": "KAZ", "UZ": "UZB",
    "TJ": "TJK", "KG": "KGZ", "TM": "TKM", "AZ": "AZE", "GE": "GEO", "AM": "ARM",
    "AF": "AFG",
    "AE": "ARE", "SA": "SAU", "QA": "QAT", "KW": "KWT", "BH": "BHR", "OM": "OMN",
    "YE": "YEM", "JO": "JOR", "LB": "LBN", "SY": "SYR", "IQ": "IRQ", "IR": "IRN",
    "IL": "ISR", "PS": "PSE", "TR": "TUR", "EG": "EGY", "MA": "MAR", "DZ": "DZA",
    "TN": "TUN", "LY": "LBY",
    "US": "USA", "CA": "CAN", "MX": "MEX", "BR": "BRA", "AR": "ARG", "CL": "CHL",
    "CO": "COL", "PE": "PER", "VE": "VEN", "EC": "ECU", "UY": "URY", "PY": "PRY",
    "BO": "BOL",
    "AU": "AUS", "NZ": "NZL", "ZA": "ZAF", "NG": "NGA", "KE": "KEN", "ET": "ETH",
    "GH": "GHA", "TZ": "TZA",
}

# 中文国名 -> alpha-2（重名如「英国」取 GB）
_CODE_BY_CN = {}
for _c, _cn in COUNTRY_CN.items():
    if _c == "UK":
        continue
    _CODE_BY_CN.setdefault(_cn, _c)

# 英文国名（词边界匹配）-> 中文名
EN_COUNTRY_CN = {
    "united states": "美国", "usa": "美国", "america": "美国",
    "japan": "日本", "south korea": "韩国", "korea": "韩国",
    "singapore": "新加坡", "hong kong": "香港", "taiwan": "台湾",
    "germany": "德国", "italy": "意大利", "france": "法国", "netherlands": "荷兰",
    "united kingdom": "英国", "switzerland": "瑞士", "sweden": "瑞典",
    "poland": "波兰", "spain": "西班牙", "portugal": "葡萄牙", "austria": "奥地利",
    "belgium": "比利时", "finland": "芬兰", "norway": "挪威", "denmark": "丹麦",
    "ireland": "爱尔兰", "russia": "俄罗斯", "ukraine": "乌克兰", "turkey": "土耳其",
    "türkiye": "土耳其", "united arab emirates": "阿联酋", "uae": "阿联酋",
    "saudi arabia": "沙特", "israel": "以色列", "iran": "伊朗", "egypt": "埃及",
    "india": "印度", "vietnam": "越南", "thailand": "泰国", "malaysia": "马来西亚",
    "indonesia": "印度尼西亚", "philippines": "菲律宾", "australia": "澳大利亚",
    "new zealand": "新西兰", "canada": "加拿大", "mexico": "墨西哥", "brazil": "巴西",
    "argentina": "阿根廷", "chile": "智利", "south africa": "南非",
}

# 已含中文国名但非标准写法的别名
CN_ALIAS = {
    "美國": "美国", "韓國": "韩国", "義大利": "意大利", "荷蘭": "荷兰",
    "德國": "德国", "法國": "法国", "英國": "英国", "瑞士": "瑞士",
    "台灣": "台湾", "臺灣": "台湾", "香港": "香港", "澳門": "澳门",
    "新加坡": "新加坡", "馬來西亞": "马来西亚", "泰國": "泰国",
    "越南": "越南", "印度尼西亞": "印度尼西亚", "菲律賓": "菲律宾",
    "澳大利亞": "澳大利亚", "紐西蘭": "新西兰", "俄羅斯": "俄罗斯",
    "土耳其": "土耳其", "阿聯酋": "阿联酋", "沙烏地": "沙特",
    "以色列": "以色列", "伊朗": "伊朗", "埃及": "埃及",
} | {cn: cn for cn in COUNTRY_CN.values()}

_DISPLAY_PRIORITY = sorted(set(CN_ALIAS.values()), key=len, reverse=True)


def _country_code_from(p):
    """从节点名/国家字段识别 ISO alpha-2 国家或地区码，识别不出返回 None。"""
    name = str(p.get("name") or "")
    # 中文地区/国名（香港/台湾/澳门优先，避免被「中国」或 🇨🇳/CN 代码抢先，
    # 如源里名为「🇨🇳 香港 xxx」时 filter 按 HK 豁免但重命名被 CN 抢先成「🇨🇳 中国」）
    low = name.lower()
    # 香港/台湾优先识别（与 classify_region 的判定口径保持一致），避免源里名为
    # 「🇨🇳 香港」「🇨🇳 Hong Kong」「港…」等节点被 CN 代码抢成「🇨🇳 中国 | CHN」
    if any(w in name for w in ("香港", "港")) or any(w in low for w in ("hong kong", "hongkong", "hkg")):
        return "HK"
    if any(w in name for w in ("台湾", "台灣", "台北", "新北", "台中", "高雄")) or any(w in low for w in ("taiwan", "taipei", "twn")):
        return "TW"
    for special, code in (("澳门", "MO"), ("澳門", "MO")):
        if special in name:
            return code
    codes = flag_to_codes(name) | set(CODE_TOKEN_RE.findall(name))
    country = str(p.get("country") or "").strip().upper()
    if country:
        codes.add(country)
    # 同节点同时带 CN 与 HK/TW 代码时（如「🇨🇳 HK-01」），按 classify_region 口径优先 HK/TW，
    # 否则会重命名成「🇨🇳 中国 | CHN」并被 selfcheck 判为残留大陆节点
    if "HK" in codes:
        return "HK"
    if "TW" in codes:
        return "TW"
    for code in sorted(codes):
        if code in COUNTRY_CN:
            return "GB" if code == "UK" else code
    for label in _DISPLAY_PRIORITY:
        if len(label) >= 2 and label in name:
            code = _CODE_BY_CN.get(label)
            if code:
                return code
    low = name.lower()
    for en, cn in EN_COUNTRY_CN.items():
        if _has_en_word(low, [en]):
            code = _CODE_BY_CN.get(cn)
            if code:
                return code
    return None


def _flag_of(code):
    if len(code) == 2 and code.isalpha():
        return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code.upper())
    return "🏳"


CITY_CN = [
    "阿姆斯特丹", "哈勒姆", "法兰克福", "纽伦堡", "慕尼黑", "柏林",
    "米兰", "巴黎", "伦敦", "苏黎世", "斯德哥尔摩", "华沙", "马德里", "里斯本",
    "维也纳", "布鲁塞尔", "布拉格", "布加勒斯特", "赫尔辛基", "奥斯陆",
    "哥本哈根", "都柏林", "雅典", "布达佩斯", "索菲亚", "基辅", "莫斯科",
    "洛杉矶", "硅谷", "圣何塞", "纽约", "西雅图", "芝加哥", "达拉斯",
    "迈阿密", "凤凰城", "华盛顿", "亚特兰大", "波士顿", "拉斯维加斯", "波特兰",
    "东京", "大阪", "名古屋", "台北", "新北", "台中", "高雄",
    "首尔", "新加坡", "曼谷", "迪拜",
]
CITY_EN = {
    "amsterdam": "阿姆斯特丹", "haarlem": "哈勒姆", "frankfurt": "法兰克福",
    "nuremberg": "纽伦堡", "munich": "慕尼黑", "berlin": "柏林",
    "milan": "米兰", "milano": "米兰", "paris": "巴黎", "london": "伦敦",
    "zurich": "苏黎世", "stockholm": "斯德哥尔摩", "warsaw": "华沙",
    "madrid": "马德里", "lisbon": "里斯本", "vienna": "维也纳",
    "brussels": "布鲁塞尔", "prague": "布拉格", "bucharest": "布加勒斯特",
    "helsinki": "赫尔辛基", "oslo": "奥斯陆", "copenhagen": "哥本哈根",
    "dublin": "都柏林", "athens": "雅典", "budapest": "布达佩斯",
    "sofia": "索菲亚", "kyiv": "基辅", "kiev": "基辅", "moscow": "莫斯科",
    "los angeles": "洛杉矶", "silicon valley": "硅谷", "san jose": "圣何塞",
    "new york": "纽约", "seattle": "西雅图", "chicago": "芝加哥",
    "dallas": "达拉斯", "miami": "迈阿密", "phoenix": "凤凰城",
    "washington": "华盛顿", "atlanta": "亚特兰大", "boston": "波士顿",
    "las vegas": "拉斯维加斯", "portland": "波特兰",
    "tokyo": "东京", "osaka": "大阪", "nagoya": "名古屋",
    "taipei": "台北", "new taipei": "新北", "taichung": "台中", "kaohsiung": "高雄",
    "seoul": "首尔", "singapore": "新加坡", "bangkok": "曼谷", "dubai": "迪拜",
}
CITY_CN_SORTED = sorted(CITY_CN, key=len, reverse=True)
CITY_EN_SORTED = sorted(CITY_EN.items(), key=lambda kv: len(kv[0]), reverse=True)


def _city_from_name(name, cn=None):
    """从原始节点名里提取具体城市（识别不出返回 None）。"""
    low = name.lower()
    for city in CITY_CN_SORTED:
        if city in name and city != (cn or ""):
            return city
    for en, city in CITY_EN_SORTED:
        if city != (cn or "") and _has_en_word(low, [en]):
            return city
    return None


def readable_name(p, used):
    """统一命名（短名，方便手机端显示）: 国旗 + 中文地区（+ 城市，若源里有），如 🇮🇹 意大利 米兰；不再带 " | XXX" 后缀代码。
    原名已符合该规范的保留原名；不符合的按规范改写。
    同一名字多个节点按出现顺序追加 #2/#3；识别不出地区统一为 🌐 未知地区。"""
    code = _country_code_from(p)
    orig = str(p.get("name") or "").strip()
    if code:
        cn = COUNTRY_CN.get(code) or code
        city = _city_from_name(orig, cn)
        base = f"{_flag_of(code)} {cn} {city}" if city else f"{_flag_of(code)} {cn}"
    else:
        base = "🌐 未知地区"
    if orig and re.fullmatch(re.escape(base) + r"(?: #\d+)?", orig):
        final = orig
    else:
        final = base
    idx = 2
    while final in used:
        final = f"{base} #{idx}"
        idx += 1
    used.add(final)
    return final


def _proxy_codes(p):
    name = str(p.get("name") or "")
    codes = flag_to_codes(name) | set(CODE_TOKEN_RE.findall(name))
    country = str(p.get("country") or "").strip().upper()
    if country:
        codes.add(country)
    return codes


def _has_en_word(low, words):
    # 英文按词边界匹配，避免 "oman" 误命中 "romania" 之类
    return any(re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", low) for w in words)


def is_middle_east(p):
    name = str(p.get("name") or "")
    low = name.lower()
    if _proxy_codes(p) & ME_CODES:
        return True
    if any(w in name for w in ME_WORDS_CN):
        return True
    if _has_en_word(low, ME_WORDS_EN):
        return True
    return False


def is_mainland_china(p):
    # 香港/台湾有自己的分组，不按中国大陆剔除（名称里可能含「中国香港/中国台湾」）
    if classify_region(p) in ("hk", "tw"):
        return False
    name = str(p.get("name") or "")
    low = name.lower()
    if _proxy_codes(p) & CN_CODES:
        return True
    if any(w in name for w in CN_WORDS_CN):
        return True
    if _has_en_word(low, CN_WORDS_EN):
        return True
    return False


def build_opener(proxy_url=""):
    # 直连（GitHub Actions 无环境代理）；需要时显式走本地代理兜底
    if proxy_url:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def mirror_urls(url):
    # 返回 (镜像名, 链接) 列表；ghfast.top 为主加速镜像，jsDelivr 最后兜底
    urls = [("raw", url)]
    if url.startswith("https://raw.githubusercontent.com/"):
        urls.append(("ghfast", "https://ghfast.top/" + url))
    m = re.match(r"https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)", url)
    if m:
        user, repo, branch, path = m.groups()
        urls.append(("jsdelivr", f"https://cdn.jsdelivr.net/gh/{user}/{repo}@{branch}/{path}"))
    return urls


def fetch(url, timeout=30):
    # 本地文件源（如私有仓库内的 legacy.yaml，不同步到公开仓库）：非 http(s) 视为相对仓库根目录的路径
    raw_url = str(url or "").strip()
    if not re.match(r"^https?://", raw_url):
        path = raw_url[len("file://"):] if raw_url.startswith("file://") else raw_url
        if not os.path.isabs(path):
            path = os.path.join(ROOT, path)
        with open(path, encoding="utf8", errors="ignore") as fh:
            return fh.read()
    req_headers = {"User-Agent": "free-europe-nodes/1.0"}
    local_proxy = os.environ.get("LOCAL_PROXY", "http://127.0.0.1:7890")
    # 尝试顺序：代理 + raw → ghfast.top 加速镜像（直连）→ 直连 raw → jsDelivr 兜底
    mirrors = dict(mirror_urls(url))
    attempts = []
    if local_proxy and "raw" in mirrors:
        attempts.append((build_opener(local_proxy), mirrors["raw"]))
    if "ghfast" in mirrors:
        attempts.append((build_opener(), mirrors["ghfast"]))
    if "raw" in mirrors:
        attempts.append((build_opener(), mirrors["raw"]))
    if "jsdelivr" in mirrors:
        attempts.append((build_opener(), mirrors["jsdelivr"]))
    last = None
    for opener, u in attempts:
        req = urllib.request.Request(u, headers=req_headers)
        for _ in range(2):
            try:
                with opener.open(req, timeout=timeout) as resp:
                    return resp.read().decode("utf-8", errors="ignore")
            except Exception as exc:  # 单源失败降级
                last = exc
    raise RuntimeError(str(last))


def parse_proxies(text):
    doc = yaml.safe_load(text) or {}
    if not isinstance(doc, dict):
        raise ValueError("top-level is not a mapping")
    proxies = doc.get("proxies")
    if not isinstance(proxies, list):
        raise ValueError("no proxies list")
    return proxies


def flag_to_codes(name):
    codes = set()
    chars = list(name)
    for i in range(len(chars) - 1):
        a, b = ord(chars[i]), ord(chars[i + 1])
        if 0x1F1E6 <= a <= 0x1F1FF and 0x1F1E6 <= b <= 0x1F1FF:
            codes.add(chr(a - 0x1F1E6 + 65) + chr(b - 0x1F1E6 + 65))
    return codes


def is_reality(p):
    for k in p.keys():
        if "reality" in str(k).lower():
            return True
    flow = str(p.get("flow") or "").lower()
    if "reality" in flow:
        return True
    return False


def valid_proxy(p):
    if not isinstance(p, dict):
        return False
    ptype = str(p.get("type") or "").lower()
    if not ptype or ptype not in ALLOWED_TYPES or ptype == "openvpn":
        return False
    if is_reality(p):
        return False
    server = str(p.get("server") or "").strip()
    if not server or server in ("undefined", "null", "none"):
        return False
    try:
        port = int(p.get("port"))
    except Exception:
        return False
    if not (0 < port < 65536):
        return False
    name = str(p.get("name") or "").strip()
    if not name or "undefined" in name.lower() or INFO_NAME_RE.search(name):
        return False
    # 广告推广节点：sni/path 等连接字段里塞 t.me / http(s) 推广链接，guard 会拦截 URL 域名白名单，
    # 且这类节点质量差，收集阶段直接剔除（含 URL 编码形式 %3a%2f%2f / %253a%252f%252f）
    def _has_promo_url(o):
        if isinstance(o, dict):
            return any(_has_promo_url(v) for v in o.values())
        if isinstance(o, list):
            return any(_has_promo_url(v) for v in o)
        if isinstance(o, str):
            low = o.lower()
            if "t.me/" in low or "vip.a3f.xyz" in low:
                return True
            if "http" in low and ("%3a" in low or "%253a" in low or "://" in low):
                return True
        return False
    if _has_promo_url(p):
        return False
    return True


def signature(p):
    items = {k: v for k, v in p.items() if k != "name"}
    try:
        return json.dumps(items, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        return repr(sorted(items.items(), key=lambda x: str(x[0])))


def classify_region(p):
    name = str(p.get("name") or "")
    low = name.lower()
    country = str(p.get("country") or "").strip().upper()
    codes = flag_to_codes(name) | set(CODE_TOKEN_RE.findall(name))
    if country:
        codes.add(country)

    # 先判东亚/北美四地，再判欧洲，其余归 other
    if codes & {"HK"} or any(w in name for w in ("香港", "港")) or any(w in low for w in ("hong kong", "hongkong", "hkg")):
        return "hk"
    if codes & {"JP"} or any(w in name for w in ("日本", "东京", "大阪", "名古屋")) or any(w in low for w in ("japan", "tokyo", "osaka", "jpn")):
        return "jp"
    if codes & {"TW"} or any(w in name for w in ("台湾", "台灣", "台北", "新北", "台中", "高雄")) or any(w in low for w in ("taiwan", "taipei", "twn")):
        return "tw"
    if codes & {"US"} or any(w in name for w in ("美国", "美國", "洛杉矶", "硅谷", "圣何塞", "纽约", "西雅图", "芝加哥", "达拉斯", "迈阿密", "凤凰城", "华盛顿", "亚特兰大")) or any(w in low for w in ("united states", "america", "los angeles", "san jose", "silicon valley", "new york", "seattle", "chicago", "dallas", "miami", "phoenix", "washington", "atlanta", "ashburn")):
        return "us"
    if any(w in name for w in EU_WORDS_CN) or any(w in low for w in EU_WORDS_EN):
        return "eu"
    if codes & EU_CODES or flag_to_codes(name) & EU_CODES:
        return "eu"
    return "other"


def load_sources():
    with open(SOURCES, encoding="utf8") as f:
        items = json.load(f)
    return [x for x in items if isinstance(x, dict) and x.get("url")]


def find_clash_bin(arg):
    candidates = [arg] if arg else []
    env = os.environ.get("CLASH_BIN")
    if env:
        candidates.append(env)
    candidates.extend([
        os.path.join(ROOT, "mihomo"),
        os.path.join(ROOT, "clash-darwin-arm"),
        shutil.which("mihomo"),
        shutil.which("clash-meta"),
        shutil.which("clash"),
    ])
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    raise RuntimeError("找不到 mihomo/clash 内核，可用 --clash-bin 或环境变量 CLASH_BIN 指定")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_mihomo(clash_bin, proxies, tmpdir):
    """启动 mihomo 临时内核，返回 (proc, api_base, stderr_path)。失败抛出带日志的异常。"""
    port = free_port()
    cfg_path = os.path.join(tmpdir, "probe.yaml")
    cfg = {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{port}",
        "proxies": proxies,
        "rules": ["MATCH,DIRECT"],
    }
    with open(cfg_path, "w", encoding="utf8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False, width=4096)
    err_path = os.path.join(tmpdir, "mihomo.stderr")
    err_file = open(err_path, "wb")
    proc = subprocess.Popen(
        [clash_bin, "-d", tmpdir, "-f", cfg_path],
        stdout=err_file, stderr=err_file,
    )
    api = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + 12
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with opener.open(api + "/version", timeout=1) as r:
                if r.status == 200:
                    return proc, api, err_path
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
        with open(err_path, "r", encoding="utf8", errors="ignore") as f:
            err = f.read()[-2000:]
    except Exception:
        pass
    raise RuntimeError("mihomo 启动失败: " + err.strip())


def drop_bad_proxies(clash_bin, proxies, tmpdir):
    """若内核解析配置失败，从错误信息中找出问题节点并剔除，最多重试若干轮。"""
    dropped = []
    for _ in range(30):
        try:
            proc, api, _ = start_mihomo(clash_bin, proxies, tmpdir)
            return proxies, dropped, proc, api
        except RuntimeError as exc:
            msg = str(exc)
            bad_name = None
            for p in proxies:
                n = str(p.get("name") or "")
                if n and n in msg:
                    bad_name = n
                    break
            if not bad_name:
                # 尝试匹配 "proxy <index>" 形态
                m = re.search(r"proxy[ :]+(\d+)", msg)
                if m:
                    idx = int(m.group(1))
                    if 0 <= idx < len(proxies):
                        bad_name = str(proxies[idx].get("name") or "")
                        proxies = proxies[:idx] + proxies[idx + 1:]
                        dropped.append(bad_name or f"#{idx}")
                        continue
                raise
            proxies = [p for p in proxies if str(p.get("name") or "") != bad_name]
            dropped.append(bad_name)
    raise RuntimeError("剔除坏节点超过 30 轮仍无法启动 mihomo")


def measure_delays(proxies, api, timeout_ms, workers, test_url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    results = {}

    def test_one(p):
        name = str(p["name"])
        q = urllib.parse.quote(name, safe="")
        url = (
            f"{api}/proxies/{q}/delay?"
            f"timeout={timeout_ms}&url={urllib.parse.quote(test_url, safe='')}"
        )
        try:
            with opener.open(url, timeout=timeout_ms / 1000.0 + 1.5) as r:
                data = json.loads(r.read().decode("utf8", errors="ignore") or "{}")
                d = data.get("delay")
                if isinstance(d, (int, float)) and d > 0:
                    return name, int(d)
        except Exception:
            pass
        return name, None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(test_one, p) for p in proxies]
        for fut in as_completed(futs):
            name, delay = fut.result()
            results[name] = delay
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="兼容旧参数：启用 mihomo 实测延迟过滤")
    ap.add_argument("--clash-bin", default="", help="mihomo/clash 内核路径")
    ap.add_argument("--proxy-timeout", type=int, default=5500, help="单节点实测超时（毫秒）")
    ap.add_argument("--max-delay", type=int, default=5000, help="保留节点的最大延迟（毫秒）")
    ap.add_argument("--max-per-group", type=int, default=50, help="每个分组最多保留的最佳节点数（0 = 不限制，全部交给本机）")
    ap.add_argument("--no-delay-filter", action="store_true",
                    help="不做云端延迟筛选（仅协议解析校验）：节点去留交本机测速判定（云端与本机出口不同，延迟不可比）")
    ap.add_argument("--workers", type=int, default=64, help="并发测速线程数")
    ap.add_argument("--no-proxy-test", action="store_true", help="跳过 mihomo 实测（仅调试用）")
    ap.add_argument("--out", default=OUT, help="输出配置路径（默认仓库根目录 clash.yaml）")
    ap.add_argument("--pre", action="store_true", help="预处理版输出（云端收集阶段，头部标注尚未本地测速）")
    args = ap.parse_args()
    load_local_env()

    sources = load_sources()
    raw_total = 0
    cand_total = 0
    reality_dropped = 0
    me_dropped = 0
    cn_dropped = 0
    seen_sig = set()
    seen_names = set()
    all_nodes = []

    # 多个源并发抓取：总耗时取最慢单源，不叠加；单源失败不影响其他源
    def _pull(src):
        try:
            return src, parse_proxies(fetch(src["url"])), None
        except Exception as exc:
            return src, [], exc

    with ThreadPoolExecutor(max_workers=max(1, len(sources))) as ex:
        pulls = list(ex.map(_pull, sources))

    for src, proxies, fetch_exc in pulls:
        name = src.get("name") or src["url"]
        if fetch_exc is not None:
            print(f"[WARN] {name}: 抓取/解析失败: {fetch_exc}")
            continue
        is_legacy = (not re.match(r"^https?://", str(src.get("url") or "").strip())) or name == "legacy-agg"
        raw_total += len(proxies)
        kept = []
        for p in proxies:
            if isinstance(p, dict) and is_reality(p):
                reality_dropped += 1
            if not valid_proxy(p):
                continue
            if is_middle_east(p):
                me_dropped += 1
                continue
            if is_mainland_china(p):
                cn_dropped += 1
                continue
            cand_total += 1
            sig = signature(p)
            if sig in seen_sig:
                continue
            seen_sig.add(sig)
            base = str(p["name"]).strip()
            final = base
            idx = 2
            while final in seen_names:
                final = f"{base}-{idx}"
                idx += 1
            seen_names.add(final)
            q = dict(p)
            q["name"] = final
            # 源级地区标记：Au1rxx by-country 文件节点名无地区（hysteria2-xxx），
            # 用 sources.json 里的 country 字段打标，保证 classify_region / readable_name 能识别。
            # 注意不能改名——同名会让 mihomo 解析失败，显示名由后面 readable_name 统一生成
            src_country = str(src.get("country") or "").strip().upper()
            if src_country:
                q["country"] = src_country
            if is_legacy:
                q["_legacy"] = True
            kept.append(q)
        print(f"[INFO] {name}: proxies={len(proxies)} kept={len(kept)}" + (" (legacy 源: 跳过云端延迟筛选，交给本地测速)" if is_legacy else ""))
        all_nodes.extend(kept)

    if not all_nodes:
        print("[FAIL] 没有可用节点，拒绝生成空配置")
        return 1

    if not args.no_proxy_test:
        clash_bin = find_clash_bin(args.clash_bin)
        with tempfile.TemporaryDirectory(prefix="mihomo-probe-") as tmpdir:
            proxies, dropped, proc, api = drop_bad_proxies(clash_bin, all_nodes, tmpdir)
            try:
                delays = None if args.no_delay_filter else measure_delays(proxies, api, args.proxy_timeout, args.workers, HEALTH_URL)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
        if dropped:
            print(f"[INFO] 内核解析失败剔除 {len(dropped)} 个坏节点")
        if args.no_delay_filter:
            alive = []
            for p in proxies:
                q = dict(p)
                q["_delay"] = 0
                alive.append(q)
            print(
                f"[INFO] 仅协议解析校验，不做云端延迟筛选: 保留 {len(alive)} / {len(proxies)}"
                f"（候选 {cand_total}，reality 过滤 {reality_dropped}，中东过滤 {me_dropped}，中国大陆过滤 {cn_dropped}）"
            )
            all_nodes = alive
        else:
            alive = []
            alive_names = set()
            for p in proxies:
                if p.get("_legacy"):
                    # legacy 本地源不做云端延迟筛选（云端 runner 侧不可达但本机可用），由本地测速决定去留
                    q = dict(p)
                    q["_delay"] = 0
                    alive.append(q)
                    alive_names.add(str(p["name"]))
                    continue
                d = delays.get(str(p["name"]))
                if d is not None and d <= args.max_delay:
                    q = dict(p)
                    q["_delay"] = d
                    alive.append(q)
                    alive_names.add(str(p["name"]))
            # 港台保底：若存活不足 3 个，用实测有响应但超过阈值的节点按延迟补齐到 3 个
            for want_k in ("hk", "tw"):
                have = sum(1 for p in alive if classify_region(p) == want_k)
                if have >= 3:
                    continue
                extra = []
                for p in proxies:
                    nm = str(p["name"])
                    if nm in alive_names:
                        continue
                    d = delays.get(nm)
                    if d is None:
                        continue
                    if classify_region(p) != want_k:
                        continue
                    extra.append((d, p))
                extra.sort(key=lambda x: (x[0], str(x[1].get("name", ""))))
                for d, p in extra[: 3 - have]:
                    q = dict(p)
                    q["_delay"] = d
                    alive.append(q)
                    alive_names.add(str(p["name"]))
                    print(f"[INFO] {REGION_GROUPS[want_k]} 保底补入(超{args.max_delay}ms阈值): {q['name']} {d}ms")
            print(
                f"[INFO] 实测延迟 <= {args.max_delay}ms 存活: {len(alive)} / {len(proxies)}"
                f"（候选 {cand_total}，reality 过滤 {reality_dropped}，中东过滤 {me_dropped}，中国大陆过滤 {cn_dropped}）"
            )
            all_nodes = alive
    else:
        for p in all_nodes:
            p["_delay"] = 0
        print(f"[INFO] 跳过实测（调试模式），节点 {len(all_nodes)}，reality 过滤 {reality_dropped}")

    if not all_nodes:
        print("[FAIL] 测活后无可用节点，拒绝覆盖现有配置")
        return 1

    # 云端确定性裁剪（Master 2026-12-21 方案 A）：不加延迟筛选，只剔除识别不出地区的节点，
    # 并按 server（IP/域名）去重，减少 pre 体积；快节点去留仍由本机测速决定。
    before_prune = len(all_nodes)
    pruned = [p for p in all_nodes if _country_code_from(p)]
    unknown_pruned = before_prune - len(pruned)
    seen_server = set()
    deduped = []
    for p in pruned:
        key = str(p.get("server") or "").strip().lower() or f"__{p.get('port')}_{p.get('name')}"
        if key in seen_server:
            continue
        seen_server.add(key)
        deduped.append(p)
    server_deduped = len(pruned) - len(deduped)
    if unknown_pruned or server_deduped:
        print(
            f"[INFO] 云端裁剪: 未知地区剔除 {unknown_pruned} + 同 server 去重 {server_deduped}"
            f" -> 保留 {len(deduped)}（不做延迟筛选）",
            flush=True,
        )
    all_nodes = deduped

    # 按地区分组，每组按延迟升序取前 N 个
    buckets = OrderedDict((k, []) for k in REGION_ORDER)
    for p in all_nodes:
        buckets[classify_region(p)].append(p)

    selected = []
    for k in REGION_ORDER:
        cond_total = len(buckets[k])
        items = sorted(buckets[k], key=lambda x: (x.get("_delay", 0), str(x.get("name", ""))))
        if args.max_per_group > 0:
            items = items[: args.max_per_group]
        # 组内按名称稳定排序，减少每日无意义 diff
        items.sort(key=lambda x: str(x.get("name", "")))
        buckets[k] = [dict(p) for p in items]
        for p in buckets[k]:
            p.pop("_delay", None)
            p.pop("_legacy", None)
        selected.extend(buckets[k])
        print(f"[INFO] {REGION_GROUPS[k]}: 候选 {cond_total} -> 保留 {len(items)}")

    if not selected:
        print("[FAIL] 分组后无可用节点，拒绝覆盖现有配置")
        return 1

    # 统一命名：全部节点改为「国旗 + 中文地区 | ISO alpha-3」，重名追加 #2/#3，未知标 🌐 未知地区 | UNK
    used_display = set()
    for k in REGION_ORDER:
        for p in buckets[k]:
            p["name"] = readable_name(p, used_display)
            # country 仅为内部归类/命名用的辅助字段，不写入 clash 节点（非标准字段，且源里格式杂乱）
            p.pop("country", None)

    # 总出口：♻️ 自动选择（全节点 url-test 自动选延迟最低）排第一位 → 分区组（按 REGION_ORDER 顺序，只列实际存在的组）→ DIRECT 兜底
    chain = [GROUP_AUTO] + [REGION_GROUPS[k] for k in REGION_ORDER if buckets[k]] + ["DIRECT"]
    # 总出口组放第一位，其后是自动选择组，再按 REGION_ORDER（欧洲 → 香港 → 台湾 → 日本 → 美国 → 其他）
    proxy_groups = [{
        "name": GROUP_OUT,
        "type": "select",
        "proxies": chain,
    }, {
        "name": GROUP_AUTO,
        "type": "url-test",
        "proxies": [p["name"] for k in REGION_ORDER for p in buckets[k]],
        "url": HEALTH_URL,
        "interval": 300,
        "tolerance": 50,
    }]
    for k in REGION_ORDER:
        if not buckets[k]:
            continue
        proxy_groups.append({
            "name": REGION_GROUPS[k],
            "type": "url-test",
            "proxies": [p["name"] for p in buckets[k]],
            "url": HEALTH_URL,
            "interval": 300,
            "tolerance": 50,
        })

    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "respect-rules": True,
            "use-hosts": True,
            "ipv6": False,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": [
                "https://doh.pub/dns-query",
                "https://dns.alidns.com/dns-query",
                "223.5.5.5",
            ],
            "proxy-server-nameserver": ["https://doh.pub/dns-query", "223.5.5.5"],
            "nameserver-policy": {
                "geosite:cn": ["https://doh.pub/dns-query", "223.5.5.5"],
            },
            "fallback": [
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query",
            ],
            "fallback-filter": {"geoip": True, "geoip-code": "CN"},
            "fake-ip-filter": [
                "+.lan", "+.local", "+.localdomain", "+.home.arpa",
                "+.arpa", "localhost", "+.cn", "geosite:cn", "geosite:private",
            ],
        },
        "proxies": selected,
        "proxy-groups": proxy_groups,
        "rules": [
            "DOMAIN-SUFFIX,local,DIRECT",
            "DOMAIN-SUFFIX,lan,DIRECT",
            "DOMAIN-SUFFIX,localhost,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
            "GEOIP,private,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,cn,DIRECT",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT",
            f"MATCH,{GROUP_OUT}",
        ],
    }

    group_summary = " / ".join(f"{REGION_GROUPS[k]}:{len(buckets[k])}" for k in REGION_ORDER if buckets[k])
    if args.no_delay_filter:
        filter_note = "云端只收集（协议解析校验 + 未知地区剔除 + 同 server 去重，不做延迟筛选，交本机测速判定）"
    else:
        filter_note = f"mihomo 实测延迟 <= {args.max_delay}ms"
    header = (
        f"# free-europe-nodes | 自动生成 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
        f"# 节点数: {len(selected)} | 排除 openvpn / reality / 中国大陆 / 中东 | {filter_note} | 分组: {group_summary}\n"
        f"# 配置链接固定不变\n"
    )
    if args.pre:
        header += (
            "# 阶段: 云端收集预处理版(clash-pre)，云端只做协议解析校验 + 未知地区剔除 + 同 server 去重（不做延迟筛选），未做本机延迟/下载测速；\n"
            "# 本机最终判定、速度标签与超时剔除后生成正式 clash.yaml\n"
        )
    body = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False, width=4096)
    full_text = header + body

    # 落盘前敏感信息闸门：含个人信息/密钥/Token/私人链接的配置拒绝写入与上传
    import guard  # noqa: E402
    leak = guard.scan_clash_text(full_text, cfg)
    if leak:
        for rule, where in leak[:20]:
            print(f"[FAIL] 敏感信息拦截: {rule} ({where})")
        print(f"[FAIL] 生成结果含 {len(leak)} 项敏感信息，拒绝写入 {OUT}")
        return 1

    out_path = os.path.abspath(args.out)
    with open(out_path, "w", encoding="utf8") as f:
        f.write(full_text)
    print(
        f"[OK] {os.path.basename(out_path)} 已生成 | 节点 {len(selected)} | 原始 {raw_total} | 候选 {cand_total} | {group_summary}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
