# 免费节点（仓库名沿用 free-europe-nodes，链接固定不变）

每天自动从公开源抓取免费节点（全地区），去重、过滤 reality/openvpn，经 mihomo 内核**真实代理请求测速**后只保留高质量节点，生成 Clash/Mihomo 可用的 `clash.yaml`。**订阅链接固定不变，每天内容自动更新。**

## 订阅链接（固定不变）

- GitHub raw：
  `https://raw.githubusercontent.com/wangzihaonick/free-europe-nodes/main/clash.yaml`
- jsDelivr 加速镜像：
  `https://cdn.jsdelivr.net/gh/wangzihaonick/free-europe-nodes@main/clash.yaml`

FlClash 里「订阅」添加任意一个即可。两个链接指向同一个仓库文件，内容一致；国内直连 raw 不稳时用 jsDelivr（CDN 缓存可能延迟几小时）。

## 自动更新

- 本地兜底：WorkBuddy 定时任务每天 04:10 执行 `scripts/daily_update.sh`
- `.github/workflows/update.yml`：每天 UTC 20:00（北京时间次日 04:00）自动运行（当前 GitHub 账户 Actions 被禁用，恢复后可用）
- 流程：抓取 `sources.json` 公开源（顺序：**先走本机代理 127.0.0.1:7890 → ghfast.top 加速镜像 → 直连 raw**，jsDelivr 最后兜底）→ 过滤无效节点/openvpn/reality/中国大陆/中东 → 去重 → mihomo 实测延迟（`generate_204`，只保留 ≤5000ms；香港/台湾若存活不足 3 个，按实测延迟用超阈值有响应的节点补齐到 3 个）→ 按地区分组 → 覆盖 `clash.yaml`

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

## 节点命名

所有节点名统一为「国旗 + 中文地区 + 可选城市（源里有就带） + ` | ` + ISO alpha-3 代码」，例如 `🇧🇪 比利时 | BEL`、`🇮🇹 意大利 米兰 | ITA`、`🇯🇵 日本 东京 | JPN`、`🇭🇰 香港 | HKG`。
**源里原名已符合该规范的保留不改**，不符合的才按规范改写；识别不出地区的统一标 `🌐 未知地区 | UNK`。
同一地区有多个节点时按顺序追加 ` #2`、` #3`…；识别不出地区的统一标 `🌐 未知地区 | UNK`。不再沿用源里五花八门的原始名称。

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
