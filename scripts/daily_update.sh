#!/bin/zsh
# 本地测速发布流程（每天北京时间 10:05 与 17:05 由定时任务触发，--force 可手动立即跑）：
#   1. 主动触发云端（小号 GitHub Actions workflow_dispatch，不等 cron 延迟），轮询最多 10 分钟下载当日 clash-pre.yaml
#   2. 以 clash-pre.yaml 为输入，本机延迟预筛（≤2000ms，每组前 50）+ 对预筛存活节点查真实 IP 归属（ip-api 批量 + 阿里 DoH 解析域名，无缓存，秒级，纠正源方自标的错误国旗/国名/城市并重新归组；ip-api 判 GB 一律改判 DE/法兰克福——该免费源把 AS212238 等机房 IP 系统性错标英国）+ 逐节点真实下载测速（分两组串行：德国/美国快组 2 轮×9MB 并发 3 不压读数；其他国家 2 轮×9MB 并发 5、每批 5 节点（并行 5，全部测完为一轮，共两轮）；全部轮次无数据才剔除；429 限流自动等 2s 重试 1 次）；速度过滤（Master 2026-12-22 定）：全局统一 5M 门槛，均速 <5M 全删，取消所有分组上限与地区特例（港台日不再全留、欧洲不再限前20、美加不再限前10）
#   3. 测 Google/GitHub/X/电报 目标延迟 + 速度，按综合分排序，节点名前缀「【速度 XM】」
#   4. selfcheck / guard / README 最新测速 -> 上传小号（私有）与大号（公开）并校验远端
# 所有筛选、命名、测速、上传规则都在 scripts/*.py 内，本脚本只编排步骤。
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${FREE_NODES_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
# 本机路径 / Python / 内核 / token 只放 .env.local（权限 600、不入库、不上传）
if [[ -f "$ROOT/.env.local" ]]; then
  set -a
  source "$ROOT/.env.local"
  set +a
fi

PY="${FREE_NODES_PY:-python3}"
GH="${GH_BIN:-/opt/homebrew/bin/gh}"
[[ -x "$GH" ]] || GH="$(command -v gh 2>/dev/null || echo gh)"
CLASH_BIN_ARG="${CLASH_BIN:-}"

SMALL_REPO="wangzihaonick2/free-europe-nodes"   # 私有：云端收集 clash-pre.yaml + 正式版
MAIN_REPO="wangzihaonick/free-europe-nodes"     # 公开：正式版 clash.yaml + README
FILE="clash.yaml"
PRE_FILE="clash-pre.yaml"
LOG_DIR="$ROOT/logs"
LOG="$LOG_DIR/$(date +%F).log"
LOCK="$ROOT/.update.lock"

FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1
WAIT_MIN="${PRE_WAIT_MIN:-10}"
if [[ $FORCE -eq 1 ]]; then WAIT_MIN=0; fi

mkdir -p "$LOG_DIR"
cd "$ROOT" || { echo "[FAIL] cd $ROOT"; exit 1; }

# 互斥锁：两个调度同时触发时排队；陈旧锁 15 分钟后自动清掉
acquired=0
for _ in {1..120}; do
  if mkdir "$LOCK" 2>/dev/null; then acquired=1; break; fi
  if [[ $(( $(date +%s) - $(stat -f %m "$LOCK" 2>/dev/null || date +%s) )) -gt 900 ]]; then
    rmdir "$LOCK" 2>/dev/null || true
    continue
  fi
  sleep 2
done
if [[ $acquired -ne 1 ]]; then
  echo "[FAIL] 等锁超时: $LOCK"
  exit 1
fi
trap 'rmdir "$LOCK" 2>/dev/null' EXIT

run_all() {
  # 当前所属时段：今天 10:00 前 -> 昨天 17:00；10:00~17:00 -> 今天 10:00；17:00 后 -> 今天 17:00
  local t10 t17 now_s slot
  now_s=$(date +%s)
  t10=$(date -j -f "%Y-%m-%d %H:%M:%S" "$(date +%F) 10:00:00" +%s 2>/dev/null || echo 0)
  t17=$(date -j -f "%Y-%m-%d %H:%M:%S" "$(date +%F) 17:00:00" +%s 2>/dev/null || echo 0)
  if [[ $now_s -ge $t17 ]]; then
    slot=$t17
  elif [[ $now_s -ge $t10 ]]; then
    slot=$t10
  else
    slot=$(( t17 - 86400 ))
  fi

  if [[ $FORCE -eq 0 ]] && grep -qs "^\[SUMMARY\] rc=0 slot=$slot " "$LOG"; then
    echo "[SKIP] 该时段已成功发布: $(grep "^\[SUMMARY\] rc=0 slot=$slot " "$LOG" | tail -1)"
    return 0
  fi

  echo "=== run start $(date '+%F %T') slot=$(date -r $slot '+%F %H:%M') ==="

  # 大号推送用的 token（本机 gh 已登录大号）。只放进程环境，不落盘不打印
  local main_token
  main_token="$($GH auth token 2>/dev/null)"
  if [[ -z "$main_token" ]]; then
    echo "[FAIL] 取不到 gh 大号 token（gh auth login 失效？）"
    return 1
  fi
  export MAIN_REPO_TOKEN="$main_token"
  if [[ -z "${SMALL_REPO_TOKEN:-}" ]]; then
    echo "[FAIL] .env.local 缺少 SMALL_REPO_TOKEN（小号私有仓库读取/上传用）"
    return 1
  fi

  # 1a) 主动触发云端收集（不等 GitHub cron 延迟；--force 手动重测时不触发）
  if [[ $FORCE -eq 0 ]]; then
    echo "[STEP] dispatch-cloud"
    "$PY" scripts/repo_sync.py dispatch --repo "$SMALL_REPO" --token-env SMALL_REPO_TOKEN --workflow update.yml
    echo "[STEP] dispatch-cloud rc=$?（失败不致命，继续等 cron/已有产物）"
  fi

  # 1b) 等云端该时段（10:00 或 17:00）的 clash-pre.yaml（commit 时间 >= slot）
  echo "[STEP] fetch-pre"
  "$PY" scripts/repo_sync.py fetch-pre --repo "$SMALL_REPO" --path "$PRE_FILE" \
    --out "$ROOT/$PRE_FILE" --since "$slot" --wait-min "$WAIT_MIN" --interval 15
  local rc=$?
  echo "[STEP] fetch-pre rc=$rc"
  if [[ $rc -eq 1 ]]; then echo "[FAIL] 取不到云端 $PRE_FILE，保留线上旧版不动"; return 1; fi

  # 2) 以 clash-pre.yaml 为输入，本机 mihomo 下载测速 -> 剔除超时 -> 打标签 -> 写回 clash.yaml
  echo "[STEP] prepare"
  cp "$PRE_FILE" "$FILE" || { echo "[FAIL] cp $PRE_FILE $FILE 失败"; return 1; }

  echo "[STEP] speedtest"
  local bin_args=()
  [[ -n "$CLASH_BIN_ARG" ]] && bin_args=(--clash-bin "$CLASH_BIN_ARG")
  # 快组(德国/美国)：2 轮 × 9MB × 并发 3，300M 宽带下实测单节点 <100M（最高约 51M），3 并发峰值约 153M 不压读数
  # 其他国家：2 轮 × 9MB × 并发 5，每批 5 节点（并行 5）：全部节点测完为第 1 轮，再测一遍为第 2 轮
  # 仍用 9MB（4MB 太短，慢节点未测出速度即结束）
  # 9MB 是 Cloudflare __down 的上限：bytes>=10000000 直接返回 429（Retry-After ~1300s），实测 9999999 仍 200
  TZ=Asia/Shanghai "$PY" scripts/speedtest.py --config "$FILE" --concurrency 3 --rounds 2 \
    --bytes 9000000 --other-concurrency 5 --other-rounds 2 --other-bytes 9000000 --other-batch-size 5 \
    --timeout 40 --drop-timeout "${bin_args[@]}"
  rc=$?
  echo "[STEP] speedtest rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] speedtest rc=$rc，放弃本次发布（远端保持旧版）"; return 1; fi

  # 2b) IP 欺诈分（Scamalytics + proxycheck 双源取较高分，免 key 100/天超额回退单源）：
  #     逐节点实测出口 IP 后按出口分打「【分】【速度值】」标签（拿不到出口的回退入口分并在明细标 src=entry）；
  #     出口归属：每节点采样 3 次一致才按出口重标改名并归地区组；轮换节点名尾加🔀并入其他节点；缺失地区组按模板补建；
  #     手动选择定序：自动选择 → 地区组（在前）→ 纯净排行组入口 → 原节点；
  #     欺诈分标签只出现在纯净排行组内的副本上，其余组只有速度标签
  echo "[STEP] ip-purity"
  "$PY" scripts/ip_purity.py --config "$FILE"
  rc=$?
  echo "[STEP] ip-purity rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] ip-purity rc=$rc"; return 1; fi

  # 3) 自检 + 敏感信息闸门 + README 最新测速区块
  echo "[STEP] selfcheck"
  local sc_out
  sc_out=$("$PY" scripts/selfcheck.py "$FILE")
  rc=$?
  printf '%s\n' "$sc_out"
  echo "[STEP] selfcheck rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] selfcheck rc=$rc"; return 1; fi

  echo "[STEP] guard"
  "$PY" scripts/guard.py "$FILE"
  rc=$?
  echo "[STEP] guard rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] guard rc=$rc 敏感信息拦截，禁止上传"; return 1; fi

  echo "[STEP] readme"
  TZ=Asia/Shanghai "$PY" scripts/readme_speed.py
  rc=$?
  echo "[STEP] readme rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] readme rc=$rc"; return 1; fi

  echo "[STEP] guard-repo"
  "$PY" scripts/guard.py --repo
  rc=$?
  echo "[STEP] guard-repo rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] guard-repo rc=$rc 仓库文件含敏感信息，禁止上传"; return 1; fi

  # 4) 上传：小号（私有）+ 大号（公开）各一份 clash.yaml / README.md
  local msg="chore: label nodes $(date +%F)"
  echo "[STEP] upload-small"
  "$PY" scripts/repo_sync.py put --repo "$SMALL_REPO" --token-env SMALL_REPO_TOKEN \
    --message "$msg" "$FILE" README.md
  rc=$?
  echo "[STEP] upload-small rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] 小号上传失败"; return 1; fi

  echo "[STEP] upload-main"
  "$PY" scripts/repo_sync.py put --repo "$MAIN_REPO" --token-env MAIN_REPO_TOKEN \
    --message "$msg" "$FILE" README.md
  rc=$?
  echo "[STEP] upload-main rc=$rc"
  if [[ $rc -ne 0 ]]; then echo "[FAIL] 大号上传失败"; return 1; fi

  local size nodes md5_local
  size=$(stat -f %z "$FILE" 2>/dev/null || echo 0)
  md5_local=$(md5 -q "$FILE" 2>/dev/null || echo "")
  nodes=$(printf '%s\n' "$sc_out" | sed -n 's/.*nodes=\([0-9]*\).*/\1/p' | head -1)
  echo "[SUMMARY] rc=0 slot=$slot size=$size md5=$md5_local nodes=$nodes"
  echo "=== run end $(date '+%F %T') ==="
  return 0
}

run_all 2>&1 | tee -a "$LOG"
exit ${pipestatus[1]}
