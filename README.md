# 免费节点（仓库名沿用 free-europe-nodes，链接固定不变）

每天自动从公开源抓取免费节点（全地区），去重、过滤 reality/openvpn，经 mihomo 内核**真实代理请求测速**后只保留高质量节点，生成 Clash/Mihomo 可用的 `clash.yaml`。

<!-- SPEEDTEST:START -->
## 最新测速结果

> 更新时间：2026-12-17 17:39（北京时间）｜真实节点 **185** 个：`【快】` 146 · `【一般】` 11 · `【差】` 28

测速方式：mihomo 内核逐节点真实下载两轮（每轮 4MB）；两轮均 ≥12Mbps 记 `【快】`，两轮无数据或最高 <3Mbps 记 `【差】`，其余记 `【一般】`。标签写在节点名最前面，例如 `【快】🇯🇵 日本 东京 #2`；分组内按速度从快到慢排序。

| 分组 | 节点数 | 【快】 | 【一般】 | 【差】 | 最快 Mbps |
|---|---|---|---|---|---|
| 🇪🇺 欧洲组 | 50 | 40 | 6 | 4 | 191.2 |
| 🇭🇰 香港组 | 3 | 2 | 0 | 1 | 21.1 |
| 🇯🇵 日本组 | 24 | 7 | 2 | 15 | 26.7 |
| 🇹🇼 台湾组 | 8 | 4 | 1 | 3 | 28.1 |
| 🇺🇸 美国组 | 50 | 49 | 1 | 0 | 584.9 |
| 🌐 其他组 | 50 | 44 | 1 | 5 | 216.7 |

最高均速 584.9 Mbps；测速结果随网络环境浮动，仅供参考（快慢不代表你当前实际速度）。

<!-- SPEEDTEST:END -->

## 分组

| 策略组 | 说明 |
|---|---|
| 🇪🇺 欧洲组 | 欧洲节点（url-test 自动选低延迟） |
| 🇭🇰 香港组 | 香港节点 |
| 🇯🇵 日本组 | 日本节点（无存活节点时该组不生成） |
| 🇹🇼 台湾组 | 台湾节点 |
| 🇺🇸 美国组 | 美国节点 |
| 🌐 其他组 | 新加坡/韩国等其他国家地区 |
| 🚀 总出口 | fallback：各分区组按顺序 → DIRECT |

每组最多保留延迟最低的 50 个节点。

## 测速备注

每天生成配置后跑 `scripts/speedtest.py`（并发 5，2 轮，每轮单节点下载 4MB，临时 mihomo 逐节点走独立 listener），**不删节点、只改节点名后缀备注**：

| 备注 | 判定（两轮结果） |
|---|---|
| `【快】` | 两轮均 ≥ 12 Mbps |
| `【一般】` | 其余（中等、一快一慢等） |
| `【差】` | 两轮都无数据，或最高 < 3 Mbps |

每个节点必带且只带这三个标签之一，无 emoji。

- 节点与各分组内均按速度排序：`【快】` → `【一般】` → `【差】`，同档按两轮均值 Mbps 从高到低
- `clash.yaml` 第一个节点固定为提示占位 `提示：免费节点，快慢不代表当前速度`（虚拟节点不可连接），各分区组内也排第一

明细（每轮 Mbps、延迟、均值）写入本地 `logs/speedtest-YYYY-MM-DD.json`（不上传）。

## 隐私与密钥防护

- `scripts/guard.py` 是发布前的敏感信息闸门：扫描本机用户目录路径、邮箱、手机号、GitHub/云厂商/模型 API Token、私钥、JWT、带凭证 URL 参数；命中即返回非 0，**禁止上传**（只报告文件/行号/规则，不回显命中内容）。
- `clash.yaml` 额外做结构校验：禁止顶层 `secret` / `authentication` / `proxy-providers` / `rule-providers` 等字段；`password`/`uuid`/`username` 等连接凭据只允许出现在 `proxies` 内（公开免费节点自身的连接凭据，来自公开源，是订阅可用所必需，不是个人密钥）；URL 域名仅允许内置 DNS 与健康检查地址。
- 调用链：`update.py` 写盘前自检 → `selfcheck.py` 校验 → `daily_update.sh` 在上传步骤前再次执行 `guard.py clash.yaml`，任一失败都不上传。
- 发布脚本/README 到 GitHub 前执行：`python3 scripts/guard.py --repo`。
- 本机 Python 与 mihomo 路径只写在 `.env.local`（权限 600、被 `.gitignore` 忽略、不在 `--repo` 扫描清单），脚本本身不含本机路径。

## 过滤规则

- 排除 `openvpn`（证书 `UnsupportedCertVersion`）
- 排除 `reality` 协议节点（`reality-opts`）
- 排除中国大陆节点（含澳门）与中东节点（含土耳其、埃及）；香港/台湾保留在各自分组
- 排除测速超时或延迟 > 5000ms 的低质量节点；香港/台湾保底至少 3 个（有实测有响应的节点时）

## 当前公开源

| 源 | 文件 |
|---|---|
| go4sharing/sub | `clash.yaml` |
| peasoft/NoMoreWalls | `list.yml` |
| mahdibland/V2RayAggregator | `Eternity.yml` |
| ripaojiedian/freenode | `clash` |
| anaer/Sub | `clash.yaml` |
| legacy-agg（本仓库 `legacy.yaml`，旧 AGG 自建快照 proxies） | `legacy.yaml` |

## 说明

- 节点全部来自公开免费源，不保证长期可用；FlClash 的 url-test 会自动选延迟最低的可达节点
- 如果某次全部源抓取失败或测活后无节点，脚本会非 0 退出，不会用空配置覆盖旧文件
- 延迟测速是在运行脚本的机器上发起的，本地每日任务的结果更贴近你实际网络
