#!/usr/bin/env bash
# Hydrat host exit router (Scheme B: veth + per-exit source address).
#
# Reads ${DATA_DIR:-./data}/exits/plan.json, reconciles host routing tables
# 4401..5399 (exit id 1..999), veth pair veth-hy-h <-> veth-hy-c, nftables
# table inet hydrat_exit and writes status.json / inventory.json atomically.
#
# The kernel strips the skb mark when a packet crosses the veth between
# network namespaces, so exit traffic is identified on the host by its
# per-exit source address 169.254.77.<2+id> instead of the fwmark: the agent
# netns routes each marked exit through the shared veth with its own source
# address, and the host nft prerouting chain restores the fwmark from that
# source to select the exit's routing table.
#
# Idempotent. Must run in the host network namespace as root.
set -Eeuo pipefail

DATA_DIR="${DATA_DIR:-./data}"
EXITS_DIR="${DATA_DIR}/exits"
PLAN_FILE="${EXITS_DIR}/plan.json"
STATUS_FILE="${EXITS_DIR}/status.json"
INVENTORY_FILE="${EXITS_DIR}/inventory.json"

MARK_BASE="0x48590000"
MARK_MASK="0xFFFF0000"
# Host rules match the full fwmark including the low exit id bits; using
# MARK_MASK here would make every exit match every host rule.
HOST_MARK_MASK="0xFFFFFFFF"
MIN_EXIT_ID=1
MAX_EXIT_ID=999
AGENT_TABLE=4400
HOST_TABLE_BASE=4400
HOST_RULE_PRIO_BASE=4400
AGENT_RULE_PRIO=9999
VETH_HOST="veth-hy-h"
VETH_CONTAINER="veth-hy-c"
VETH_HOST_IP="169.254.77.1/24"
VETH_CONTAINER_IP="169.254.77.2/24"
# Exit id N owns source address <veth network>.<2+N>; the /24 host range
# bounds the addressable exit ids at 252.
MAX_SADDR_ID=252
LOCK_FILE="${HYDRAT_EXIT_LOCK_FILE:-/run/lock/hydrat-exit-router.lock}"
CONTAINER_NAME="${HYDRAT_CONTAINER:-}"
# The controller container writes plan.json into EXITS_DIR as this uid:gid
# (compose runs the controller with user: "10001:10001"). The script creates
# the directory as root, so it must hand ownership over explicitly.
EXITS_UID="${HYDRAT_EXITS_UID:-10001}"
EXITS_GID="${HYDRAT_EXITS_GID:-10001}"

PLAN_GENERATION=0
declare -a PLAN_IDS=() PLAN_NAMES=() PLAN_KINDS=() PLAN_IFACES=() PLAN_ENABLED=() PLAN_TIMEOUTS=()
declare -A ACTIVE_IDS=()
AGENT_PID=""
RESOLVED_CONTAINER=""

log() {
  printf '%s hydrat-exit-router: %s\n' "$(date -Is)" "$*" >&2
}

log_warn() {
  printf '%s hydrat-exit-router: WARNING: %s\n' "$(date -Is)" "$*" >&2
}

die() {
  log "ERROR: $*"
  exit 1
}

acquire_lock() {
  local lock_dir
  lock_dir=$(dirname -- "$LOCK_FILE")
  mkdir -p "$lock_dir"
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    log "another instance is running; skipping this run"
    exit 0
  fi
}

resolve_container() {
  if [[ -n "$CONTAINER_NAME" ]]; then
    RESOLVED_CONTAINER="$CONTAINER_NAME"
    return 0
  fi
  if docker inspect hydrat >/dev/null 2>&1; then
    RESOLVED_CONTAINER="hydrat"
    return 0
  fi
  RESOLVED_CONTAINER=$(docker ps \
    --filter 'label=com.docker.compose.service=gateway' \
    --format '{{.Names}}' 2>/dev/null | head -n1 || true)
  [[ -n "$RESOLVED_CONTAINER" ]] || return 1
  return 0
}

find_agent_pid() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed"
  if ! resolve_container; then
    die "hydrat gateway container not found"
  fi

  local top_out
  top_out=$(docker top "$RESOLVED_CONTAINER" 2>/dev/null || true)
  AGENT_PID=$(printf '%s\n' "$top_out" | awk '
    /hydrat[[:space:]]+agent/ && $2 ~ /^[0-9]+$/ { print $2; exit }
  ')
  if [[ -z "$AGENT_PID" ]]; then
    die "hydrat agent PID not found via docker top ${RESOLVED_CONTAINER}"
  fi
  [[ "$AGENT_PID" =~ ^[0-9]+$ ]] || die "invalid hydrat agent PID: $AGENT_PID"
}

validate_plan() {
  local file="$1"
  if ! jq -e '
    def is_int: type == "number" and . == floor;
    def is_iface: type == "string" and test("^[A-Za-z0-9_.-]{1,15}$");
    if type != "object" then
      error("plan root must be an object")
    elif (.generation | (is_int and . >= 0) | not) then
      error("plan generation must be a non-negative integer")
    elif (.exits | type) != "array" then
      error("plan exits must be an array")
    else
      .exits as $exits
      | if ($exits | all(
          type == "object"
          and (.id | (is_int and . >= 1 and . <= 999))
          and (.name | (type == "string" and length > 0))
          and (.kind | (type == "string" and
                (. == "wireguard" or . == "amneziawg" or . == "tun" or . == "unknown")))
          and (.host_iface | is_iface)
          and (.enabled | type == "boolean")
          and ((.handshake_timeout_sec == null)
               or (.handshake_timeout_sec | (is_int and . > 0)))
        ))
        then
          if (($exits | map(.id) | length) == ($exits | map(.id) | unique | length)) then
            true
          else
            error("plan contains duplicate exit ids")
          end
        else
          error("plan contains an invalid exit entry")
        end
    end
  ' "$file" >/dev/null; then
    die "invalid plan file $file"
  fi
}

load_plan() {
  if [[ ! -f "$PLAN_FILE" ]]; then
    log_warn "plan file $PLAN_FILE not found; treating as empty plan"
    PLAN_GENERATION=0
    return 0
  fi

  validate_plan "$PLAN_FILE"
  PLAN_GENERATION=$(jq -r '.generation' "$PLAN_FILE")
  [[ "$PLAN_GENERATION" =~ ^[0-9]+$ ]] || die "unexpected plan generation: $PLAN_GENERATION"

  local id name kind iface enabled timeout
  while IFS=$'\t' read -r id name kind iface enabled timeout; do
    [[ -n "$id" ]] || continue
    [[ "$id" =~ ^[0-9]+$ ]] || die "invalid exit id: $id"
    (( id >= MIN_EXIT_ID && id <= MAX_EXIT_ID )) || die "exit id out of range: $id"
    [[ "$iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "invalid host_iface for exit $id: $iface"
    case "$kind" in
      wireguard | amneziawg | tun | unknown) ;;
      *) die "invalid kind for exit $id: $kind" ;;
    esac
    [[ "$enabled" == "true" || "$enabled" == "false" ]] || die "invalid enabled for exit $id"
    if [[ "$timeout" != "null" && ! "$timeout" =~ ^[0-9]+$ ]]; then
      die "invalid handshake_timeout_sec for exit $id"
    fi

    PLAN_IDS+=("$id")
    PLAN_NAMES+=("$name")
    PLAN_KINDS+=("$kind")
    PLAN_IFACES+=("$iface")
    PLAN_ENABLED+=("$enabled")
    PLAN_TIMEOUTS+=("$timeout")
    if [[ "$enabled" == "true" ]]; then
      if [[ -n "${ACTIVE_IDS[$id]:-}" ]]; then
        die "duplicate exit id in plan: $id"
      fi
      ACTIVE_IDS["$id"]=1
    fi
  done < <(jq -r '
    .exits[]
    | [
        .id,
        .name,
        .kind,
        .host_iface,
        (.enabled | tostring),
        (if .handshake_timeout_sec == null then "null" else (.handshake_timeout_sec | tostring) end)
      ]
    | @tsv
  ' "$PLAN_FILE")
}

ensure_veth_pair() {
  local host_exists=0 agent_exists=0
  if ip link show dev "$VETH_HOST" >/dev/null 2>&1; then
    host_exists=1
  fi
  if nsenter -t "$AGENT_PID" -n ip link show dev "$VETH_CONTAINER" >/dev/null 2>&1; then
    agent_exists=1
  fi

  if (( host_exists == 1 && agent_exists == 1 )); then
    local h_idx h_link line a_idx a_link
    h_idx=$(cat "/sys/class/net/$VETH_HOST/ifindex" 2>/dev/null || echo 0)
    h_link=$(cat "/sys/class/net/$VETH_HOST/iflink" 2>/dev/null || echo 0)
    line=$(nsenter -t "$AGENT_PID" -n ip -o link show dev "$VETH_CONTAINER" 2>/dev/null || true)
    a_idx=$(printf '%s\n' "$line" | awk -F'[:@ ]+' '{ print $1 }')
    a_link=$(printf '%s\n' "$line" | awk -F'@if' '{ print $2 }' | awk -F':' '{ print $1 }')
    if [[ "$h_link" == "$a_idx" && "$a_link" == "$h_idx" ]]; then
      return 0
    fi
    log_warn "veth pair mismatch (host $h_idx->$h_link, agent $a_idx->$a_link); recreating"
  fi

  if (( agent_exists == 1 )); then
    nsenter -t "$AGENT_PID" -n ip link del dev "$VETH_CONTAINER" 2>/dev/null || true
  fi
  if (( host_exists == 1 )); then
    ip link del dev "$VETH_HOST" 2>/dev/null || true
  fi
  if ip link show dev "$VETH_CONTAINER" >/dev/null 2>&1; then
    ip link del dev "$VETH_CONTAINER" 2>/dev/null || true
  fi

  ip link add "$VETH_HOST" type veth peer name "$VETH_CONTAINER"
  ip link set dev "$VETH_CONTAINER" netns "$AGENT_PID"
}

configure_agent_netns() {
  local _
  for _ in $(seq 1 20); do
    if nsenter -t "$AGENT_PID" -n ip link show dev "$VETH_CONTAINER" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  nsenter -t "$AGENT_PID" -n ip link show dev "$VETH_CONTAINER" >/dev/null 2>&1 \
    || die "veth peer $VETH_CONTAINER did not appear in agent netns"

  nsenter -t "$AGENT_PID" -n ip link set dev "$VETH_CONTAINER" up
  # Flush first: a stale address from an earlier subnet layout would keep its
  # broadcast alias alive and make per-exit source addresses invalid.
  nsenter -t "$AGENT_PID" -n ip -4 addr flush dev "$VETH_CONTAINER" 2>/dev/null || true
  nsenter -t "$AGENT_PID" -n ip addr replace "$VETH_CONTAINER_IP" dev "$VETH_CONTAINER"
  # The default route must go through the host-side veth address. An on-link
  # "default dev" route would make the agent ARP for every external address
  # on the link, and the host does not answer foreign ARP requests.
  nsenter -t "$AGENT_PID" -n ip route replace default \
    via "${VETH_HOST_IP%%/*}" dev "$VETH_CONTAINER" table "$AGENT_TABLE"

  while nsenter -t "$AGENT_PID" -n ip rule del pref "$AGENT_RULE_PRIO" 2>/dev/null; do
    :
  done
  nsenter -t "$AGENT_PID" -n ip rule add pref "$AGENT_RULE_PRIO" \
    fwmark "$MARK_BASE/$MARK_MASK" lookup "$AGENT_TABLE"
}

configure_host_veth() {
  ip -4 addr flush dev "$VETH_HOST" 2>/dev/null || true
  ip addr replace "$VETH_HOST_IP" dev "$VETH_HOST"
  ip link set dev "$VETH_HOST" up

  # Loose reverse-path filtering is required for asymmetric routing through veth.
  if ! sysctl -w "net.ipv4.conf.${VETH_HOST}.rp_filter=2" >/dev/null 2>&1; then
    local proc_path="/proc/sys/net/ipv4/conf/${VETH_HOST}/rp_filter"
    if [[ -w "$proc_path" ]]; then
      printf '2\n' >"$proc_path"
    else
      die "failed to set rp_filter=2 on ${VETH_HOST}"
    fi
  fi
  local rp_value
  rp_value=$(cat "/proc/sys/net/ipv4/conf/${VETH_HOST}/rp_filter" 2>/dev/null || echo "")
  [[ "$rp_value" == "2" ]] || die "rp_filter on ${VETH_HOST} is '${rp_value}', expected 2"
}

delete_rule_pref() {
  local pref="$1"
  while ip rule del pref "$pref" 2>/dev/null; do
    :
  done
}

# exit_saddr prints the per-exit source address <veth network>.<2+id>.
exit_saddr() {
  local base="${VETH_CONTAINER_IP%%/*}"
  base="${base%.*}"
  printf '%s.%d\n' "$base" $((2 + $1))
}

reconcile_routes() {
  local pref id table

  # Remove stale host rules in 4401..5399 that are not active in the plan.
  while IFS= read -r pref; do
    [[ -n "$pref" ]] || continue
    id=$((pref - HOST_RULE_PRIO_BASE))
    if [[ -z "${ACTIVE_IDS[$id]:-}" ]]; then
      delete_rule_pref "$pref"
    fi
  done < <(ip -o rule show 2>/dev/null | awk '
    {
      p = $1
      sub(/:$/, "", p)
      if (p ~ /^[0-9]+$/ && p + 0 >= 4401 && p + 0 <= 5399) print p
    }
  ')

  # Flush stale host tables in 4401..5399 that are not active in the plan.
  while IFS= read -r table; do
    [[ -n "$table" ]] || continue
    id=$((table - HOST_TABLE_BASE))
    if [[ -z "${ACTIVE_IDS[$id]:-}" ]]; then
      ip route flush table "$table" 2>/dev/null || true
    fi
  done < <(ip -o route show table all 2>/dev/null | awk '
    {
      for (i = 1; i <= NF; i++) {
        if ($i == "table" && $(i + 1) ~ /^[0-9]+$/) {
          t = $(i + 1) + 0
          if (t >= 4401 && t <= 5399) print t
        }
      }
    }
  ' | sort -un)

  # Remove stale agent-side per-exit state for exits that are no longer
  # active: fwmark rule, routed table and the per-exit source address.
  while IFS= read -r pref; do
    [[ -n "$pref" ]] || continue
    id=$((pref - HOST_RULE_PRIO_BASE))
    if [[ -z "${ACTIVE_IDS[$id]:-}" ]]; then
      while nsenter -t "$AGENT_PID" -n ip rule del pref "$pref" 2>/dev/null; do
        :
      done
      nsenter -t "$AGENT_PID" -n ip route flush table "$pref" 2>/dev/null || true
      nsenter -t "$AGENT_PID" -n ip addr del "$(exit_saddr "$id")/24" \
        dev "$VETH_CONTAINER" 2>/dev/null || true
    fi
  done < <(nsenter -t "$AGENT_PID" -n ip -o rule show 2>/dev/null | awk '
    {
      p = $1
      sub(/:$/, "", p)
      if (p ~ /^[0-9]+$/ && p + 0 >= 4401 && p + 0 <= 5399) print p
    }
  ')

  # Apply active exits.
  local i saddr agent_table agent_prio mark
  for i in "${!PLAN_IDS[@]}"; do
    id="${PLAN_IDS[$i]}"
    [[ -n "${ACTIVE_IDS[$id]:-}" ]] || continue
    local iface="${PLAN_IFACES[$i]}"
    table=$((HOST_TABLE_BASE + id))
    local prio=$((HOST_RULE_PRIO_BASE + id))
    mark=$(printf '0x%08X' $((MARK_BASE | id)))

    ip route flush table "$table" 2>/dev/null || true
    # Fail-closed: the blackhole must exist before any interface route.
    ip route add blackhole default metric 1000 table "$table"
    if ip link show dev "$iface" >/dev/null 2>&1; then
      if ! ip route add default dev "$iface" table "$table"; then
        log_warn "failed to add default route via $iface for exit id=$id; leaving blackhole only"
      fi
    else
      log_warn "host interface $iface for exit id=$id is absent; fail-closed blackhole only"
    fi

    delete_rule_pref "$prio"
    ip rule add pref "$prio" fwmark "$mark/$HOST_MARK_MASK" lookup "$table"

    # Agent-side identification. The fwmark is stripped when the packet
    # crosses the veth, so this exit's traffic leaves with a dedicated source
    # address; the host nft prerouting chain restores the mark from it.
    if (( id > MAX_SADDR_ID )); then
      log_warn "exit id=$id exceeds the per-exit source address pool (max $MAX_SADDR_ID); its traffic stays unidentifiable"
      continue
    fi
    saddr="$(exit_saddr "$id")"
    agent_table="$table"
    agent_prio="$prio"
    nsenter -t "$AGENT_PID" -n ip addr replace "$saddr/24" dev "$VETH_CONTAINER" \
      || log_warn "failed to assign source address $saddr for exit id=$id"
    while nsenter -t "$AGENT_PID" -n ip rule del pref "$agent_prio" 2>/dev/null; do
      :
    done
    nsenter -t "$AGENT_PID" -n ip rule add pref "$agent_prio" fwmark "$mark" \
      lookup "$agent_table"
    nsenter -t "$AGENT_PID" -n ip route replace default \
      via "${VETH_HOST_IP%%/*}" dev "$VETH_CONTAINER" src "$saddr" \
      table "$agent_table"
  done
}

render_nftables() {
  local tmp mark id i
  tmp=$(mktemp /tmp/hydrat-exit-nft.XXXXXX)
  {
    cat <<'NFT'
add table inet hydrat_exit
flush table inet hydrat_exit
table inet hydrat_exit {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
NFT
    # Restore the exit fwmark from the per-exit source address: the kernel
    # strips the agent-side mark when the packet crosses the veth.
    for i in "${!PLAN_IDS[@]}"; do
      id="${PLAN_IDS[$i]}"
      [[ -n "${ACTIVE_IDS[$id]:-}" ]] || continue
      (( id > MAX_SADDR_ID )) && continue
      mark=$(printf '0x%08X' $((MARK_BASE | id)))
      printf '\t\tiifname "%s" ip saddr %s meta mark set %s\n' \
        "$VETH_HOST" "$(exit_saddr "$id")" "$mark"
    done
    cat <<'NFT'
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		tcp flags syn tcp option maxseg size set rt mtu
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		# Exit traffic keeps its veth link-local source; the far end cannot
		# route replies back to it, so masquerade to the exit interface
		# address and let conntrack restore the original tuple.
		meta mark and 0xffff0000 == 0x48590000 masquerade
	}
}
NFT
  } >"$tmp" || {
    rm -f "$tmp"
    die "failed to write nftables script"
  }
  if ! nft -f "$tmp"; then
    rm -f "$tmp"
    die "failed to apply inet hydrat_exit nftables table"
  fi
  rm -f "$tmp"
}

ensure_docker_user_rules() {
  if command -v nft >/dev/null 2>&1 && nft list chain ip filter DOCKER-USER >/dev/null 2>&1; then
    local chain
    chain=$(nft list chain ip filter DOCKER-USER 2>/dev/null || true)
    if ! grep -Fq "iifname \"$VETH_HOST\"" <<<"$chain"; then
      nft insert rule ip filter DOCKER-USER iifname "$VETH_HOST" accept
    fi
    if ! grep -Fq "oifname \"$VETH_HOST\"" <<<"$chain"; then
      nft insert rule ip filter DOCKER-USER oifname "$VETH_HOST" accept
    fi
    return 0
  fi

  if command -v iptables >/dev/null 2>&1 && iptables -S DOCKER-USER >/dev/null 2>&1; then
    if ! iptables -C DOCKER-USER -i "$VETH_HOST" -j ACCEPT 2>/dev/null; then
      iptables -I DOCKER-USER 1 -i "$VETH_HOST" -j ACCEPT
    fi
    if ! iptables -C DOCKER-USER -o "$VETH_HOST" -j ACCEPT 2>/dev/null; then
      iptables -I DOCKER-USER 1 -o "$VETH_HOST" -j ACCEPT
    fi
    return 0
  fi

  log_warn "DOCKER-USER chain not found; skipping iptables/nftables allow rule"
}

collect_status() {
  local jsonl tmp ts
  ts=$(date -Iseconds)
  jsonl=$(mktemp /tmp/hydrat-status.XXXXXX.jsonl)
  : >"$jsonl"

  local i id name kind iface enabled timeout operstate carrier endpoint age_json timeout_json obj
  for i in "${!PLAN_IDS[@]}"; do
    id="${PLAN_IDS[$i]}"
    name="${PLAN_NAMES[$i]}"
    kind="${PLAN_KINDS[$i]}"
    iface="${PLAN_IFACES[$i]}"
    enabled="${PLAN_ENABLED[$i]}"
    timeout="${PLAN_TIMEOUTS[$i]}"

    if [[ -e "/sys/class/net/$iface" ]]; then
      operstate=$(cat "/sys/class/net/$iface/operstate" 2>/dev/null || echo unknown)
      carrier=$(cat "/sys/class/net/$iface/carrier" 2>/dev/null || echo 0)
      [[ "$carrier" =~ ^[01]$ ]] || carrier=0
    else
      operstate="unknown"
      carrier="0"
    fi

    obj=$(jq -cn \
      --argjson id "$id" \
      --arg name "$name" \
      --arg kind "$kind" \
      --arg host_iface "$iface" \
      --argjson enabled "$enabled" \
      --arg operstate "$operstate" \
      --argjson carrier "$carrier" \
      '{
        id: $id,
        name: $name,
        kind: $kind,
        host_iface: $host_iface,
        enabled: $enabled,
        operstate: $operstate,
        carrier: $carrier
      }')

    if [[ "$kind" == "wireguard" || "$kind" == "amneziawg" ]]; then
      local tool="wg"
      if [[ "$kind" == "amneziawg" ]] && command -v awg >/dev/null 2>&1; then
        tool="awg"
      fi
      endpoint=""
      local handshake_max=0
      if command -v "$tool" >/dev/null 2>&1 && [[ -e "/sys/class/net/$iface" ]]; then
        local endpoints_out handshakes_out
        endpoints_out=$("$tool" show "$iface" endpoints 2>/dev/null || true)
        endpoint=$(printf '%s\n' "$endpoints_out" | awk 'NF >= 2 { print $2; exit }')
        handshakes_out=$("$tool" show "$iface" latest-handshakes 2>/dev/null || true)
        handshake_max=$(printf '%s\n' "$handshakes_out" | awk '
          NF >= 2 && $2 ~ /^[0-9]+$/ {
            v = $2 + 0
            if (v > max) max = v
          }
          END { print max + 0 }
        ')
      fi
      if (( handshake_max > 0 )); then
        local now age
        now=$(date +%s)
        age=$((now - handshake_max))
        if (( age < 0 )); then
          age=0
        fi
        age_json="$age"
      else
        age_json="null"
      fi
      if [[ "$timeout" == "null" ]]; then
        timeout_json="null"
      else
        timeout_json="$timeout"
      fi
      obj=$(printf '%s' "$obj" | jq -c \
        --arg endpoint "$endpoint" \
        --argjson last_handshake_age_sec "$age_json" \
        --argjson handshake_timeout_sec "$timeout_json" \
        '. + {
          endpoint: $endpoint,
          last_handshake_age_sec: $last_handshake_age_sec,
          handshake_timeout_sec: $handshake_timeout_sec
        }')
    fi

    printf '%s\n' "$obj" >>"$jsonl"
  done

  tmp=$(mktemp "${STATUS_FILE}.XXXXXX")
  if ! jq -s \
    --argjson generation "$PLAN_GENERATION" \
    --arg generated_at "$ts" \
    '{generation: $generation, generated_at: $generated_at, exits: .}' \
    "$jsonl" >"$tmp"; then
    rm -f "$tmp" "$jsonl"
    die "failed to build status.json"
  fi
  rm -f "$jsonl"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$STATUS_FILE"
}

write_inventory() {
  local ts line iface tmp
  local -a names=()
  ts=$(date -Iseconds)

  while IFS= read -r line; do
    iface=${line%%@*}
    [[ -n "$iface" ]] || continue
    case "$iface" in
      lo | veth* | docker* | br-*) continue ;;
    esac
    names+=("$iface")
  done < <(ip -o link show 2>/dev/null | awk -F': ' '{ print $2 }')

  tmp=$(mktemp "${INVENTORY_FILE}.XXXXXX")
  if ! jq -n \
    --arg generated_at "$ts" \
    --args '{generated_at: $generated_at, host_interfaces: $ARGS.positional}' \
    "${names[@]}" >"$tmp"; then
    rm -f "$tmp"
    die "failed to build inventory.json"
  fi
  chmod 0644 "$tmp"
  mv -f "$tmp" "$INVENTORY_FILE"
}

main() {
  trap 'log "aborted at line $LINENO: $BASH_COMMAND"' ERR
  acquire_lock
  mkdir -p "$EXITS_DIR"
  if ! chown "$EXITS_UID:$EXITS_GID" "$EXITS_DIR"; then
    log_warn "failed to chown $EXITS_DIR to $EXITS_UID:$EXITS_GID; controller plan.json writes may fail"
  fi
  load_plan
  find_agent_pid
  ensure_veth_pair
  configure_agent_netns
  configure_host_veth
  reconcile_routes
  render_nftables
  ensure_docker_user_rules
  collect_status
  write_inventory
  log "applied plan generation=${PLAN_GENERATION} active_exits=${#ACTIVE_IDS[@]}"
}

main "$@"
