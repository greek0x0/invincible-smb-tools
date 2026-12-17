#!/usr/bin/env bash
# smb_version.sh - get the Samba / SMB server version from a host.
#
# Pure bash port of smb_version.go. Speaks SMB1 over /dev/tcp and /dev/udp
# (no smbclient, tcpdump, sudo or libraries; needs only bash 4+, od, timeout):
#   1. NetBIOS node-status query (UDP 137) to learn the server's name
#   2. NetBIOS session request (port 139) or direct TCP (port 445)
#   3. SMB1 NEGOTIATE offering old dialects (PC NETWORK PROGRAM 1.0 ... NT LM 0.12)
#   4. Anonymous / guest SESSION_SETUP_ANDX -> NativeOS + NativeLanMan,
#      e.g. "Unix" / "Samba 2.2.1a"
#
# Every network operation has a hard deadline, plus a global watchdog.
#
# Usage: smb_version.sh [-p 139,445] [-t 5] [-v] <host>

set -u
T=5; PORTS="139,445"; V=0

usage() { echo "Usage: $0 [-p 139,445] [-t 5] [-v] <host>" >&2; exit 2; }
while getopts "p:t:vh" o; do
  case $o in p) PORTS=$OPTARG ;; t) T=$OPTARG ;; v) V=1 ;; *) usage ;; esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
HOST=$1

vlog() { [ "$V" = 1 ] && echo "    [v] $*" >&2; return 0; }

# ------------------------------------------------------------ hex helpers --
# All packets are handled as lowercase hex strings (bash can't hold NULs).
tohex()   { od -An -tx1 -v | tr -d ' \n'; }
str2hex() { printf '%s' "$1" | tohex; }
hex2bin() { [ -n "$1" ] && printf "$(sed 's/../\\x&/g' <<<"$1")"; }
hex2str() { hex2bin "$1" | tr -d '\0'; }
B()    { echo $((16#${1:$2*2:2})); }                                   # byte
le16() { echo $((16#${1:$2*2+2:2}${1:$2*2:2})); }
le32() { echo $((16#${1:$2*2+6:2}${1:$2*2+4:2}${1:$2*2+2:2}${1:$2*2:2})); }
h16()  { printf '%02x%02x' $(($1 & 255)) $(($1 >> 8 & 255)); }
h32()  { printf '%02x%02x%02x%02x' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)); }

# ---------------------------------------------------------------- NetBIOS --
# nbname NAME SUFFIX_HEX PAD_HEX -> first-level encoded name (34 bytes, hex)
nbname() {
  local n=${1^^} raw out=20 i b
  raw=$(str2hex "${n:0:15}")
  while [ ${#raw} -lt 30 ]; do raw+=$3; done
  raw+=$2
  for ((i = 0; i < 32; i += 2)); do
    b=$((16#${raw:i:2}))
    out+=$(printf '%02x%02x' $((0x41 + (b >> 4))) $((0x41 + (b & 15))))
  done
  echo "${out}00"
}

NB_SERVER=""; NB_WG=""
node_status() {
  { exec 4<>"/dev/udp/$HOST/137"; } 2>/dev/null || return 1
  local q r off len count i name suf flags
  q="133700000001000000000000$(nbname '*' 00 00)00210001"
  hex2bin "$q" >&4
  r=$(timeout "$T" dd bs=2048 count=1 <&4 2>/dev/null | tohex)
  exec 4>&-
  len=$((${#r} / 2))
  [ "$len" -gt 0 ] || { vlog "NBSTAT: no reply"; return 1; }
  vlog "NBSTAT reply $len bytes"
  off=12
  while ((off < len)) && [ "$(B "$r" $off)" -ne 0 ]; do
    if (($(B "$r" $off) & 0xc0 == 0xc0)); then off=$((off + 1)); break; fi
    off=$((off + $(B "$r" $off) + 1))
  done
  off=$((off + 11))
  ((off < len)) || { vlog "short NBSTAT reply"; return 1; }
  count=$(B "$r" $off); off=$((off + 1))
  for ((i = 0; i < count && off + 18 <= len; i++)); do
    name=$(hex2str "${r:off*2:30}" | sed 's/ *$//')
    suf=$(B "$r" $((off + 15))); flags=$(B "$r" $((off + 16)))
    vlog "  name $(printf '%-15s <%02x> group=%d' "$name" "$suf" $((flags >> 7 & 1)))"
    if ((suf == 0x20 && !(flags & 0x80))) && [ -z "$NB_SERVER" ]; then NB_SERVER=$name; fi
    if ((suf == 0x00 && (flags & 0x80))) && [ -z "$NB_WG" ]; then NB_WG=$name; fi
    off=$((off + 18))
  done
}

# ------------------------------------------------------------- transport --
tcp_close() { { exec 3>&-; } 2>/dev/null; }
tcp_open() { # bounded connect check, then the real socket on fd 3
  tcp_close
  timeout "$T" bash -c ": <>/dev/tcp/$HOST/$1" 2>/dev/null || return 1
  { exec 3<>"/dev/tcp/$HOST/$1"; } 2>/dev/null
}
send()  { hex2bin "$1" >&3; }
recvn() { timeout "$T" dd bs="$1" count=1 iflag=fullblock <&3 2>/dev/null | tohex; }

smb_send() { send "00$(printf '%06x' $((${#1} / 2)))$1"; }

R=""
smb_recv() {
  local hdr l
  while :; do
    hdr=$(recvn 4)
    [ ${#hdr} -eq 8 ] || { ERR="connection closed / timeout"; return 1; }
    l=$(((16#${hdr:2:2} & 1) << 16 | 16#${hdr:4:4}))
    R=""; [ "$l" -gt 0 ] && R=$(recvn "$l")
    [ "${hdr:0:2}" = 85 ] && continue            # keepalive
    [ "${hdr:0:2}" = 00 ] || { ERR="unexpected NetBIOS packet type 0x${hdr:0:2}"; return 1; }
    [ "$V" = 1 ] && hex2bin "$R" | od -A x -t x1z -v >&2
    return 0
  done
}

# dial PORT: on 139 also do the NetBIOS session request, trying each name
dial() {
  local port=$1 name body resp l
  if [ "$port" != 139 ]; then
    tcp_open "$port" || { ERR="connect to $HOST:$port failed"; return 1; }
    return 0
  fi
  ERR="no names to try"
  for name in "${NAMES[@]}"; do
    tcp_open 139 || { ERR="connect to $HOST:139 failed"; return 1; }
    body="$(nbname "$name" 20 20)$(nbname SMBVERSION 00 20)"
    send "8100$(printf '%04x' $((${#body} / 2)))$body"
    resp=$(recvn 4)
    if [ ${#resp} -eq 8 ]; then
      l=$((16#${resp:4:4})); [ "$l" -gt 0 ] && recvn "$l" >/dev/null
      if [ "${resp:0:2}" = 82 ]; then
        vlog "NetBIOS session accepted with called name \"$name\""
        return 0
      fi
      ERR="NetBIOS session refused for name \"$name\" (0x${resp:0:2})"
    else
      ERR="no NetBIOS session reply for name \"$name\""
    fi
    vlog "$ERR"; tcp_close
  done
  return 1
}

# ------------------------------------------------------------------ SMB1 --
DIALECTS=("PC NETWORK PROGRAM 1.0" "MICROSOFT NETWORKS 1.03" "MICROSOFT NETWORKS 3.0"
  "LANMAN1.0" "Windows for Workgroups 3.1a" "LM1.2X002" "LANMAN2.1" "NT LM 0.12")

# smb_hdr CMD_HEX UID_HEX -> 32-byte SMB1 header
smb_hdr() { echo "ff534d42${1}00000000""18""0100""0000000000000000000000000000""fffe${2}0100"; }

# splitstr HEX UNICODE(0/1) ABSOFF -> one decoded string per line
splitstr() {
  local h=$1 cur="" c x i
  if [ "$2" = 1 ]; then
    (($3 % 2)) && h=${h:2}
    for ((i = 0; i + 4 <= ${#h}; i += 4)); do
      c=$((16#${h:i+2:2}${h:i:2}))
      if ((c == 0)); then printf "$cur\n"; cur=""
      elif ((c < 128)); then printf -v x '\\x%02x' "$c"; cur+=$x
      else printf -v x '\\u%04x' "$c"; cur+=$x; fi
    done
  else
    for ((i = 0; i + 2 <= ${#h}; i += 2)); do
      c=${h:i:2}
      if [ "$c" = 00 ]; then printf "$cur\n"; cur=""; else cur+="\\x$c"; fi
    done
  fi
  [ -n "$cur" ] && printf "$cur\n"
  return 0
}

NEG_DIALECT=""; NEG_WC=0; NEG_KEY=0; NEG_DOMAIN=""; NEG_SERVER=""; NEG_RAW=""
negotiate() {
  local d="" x pkt len idx uni chlen bc data S
  for x in "${DIALECTS[@]}"; do d+="02$(str2hex "$x")00"; done
  pkt="$(smb_hdr 72 0000)00$(h16 $((${#d} / 2)))$d"
  smb_send "$pkt"
  smb_recv || return 1
  len=$((${#R} / 2))
  if ((len < 37)) || [ "${R:0:8}" != ff534d42 ]; then
    if [ "${R:0:8}" = fe534d42 ]; then ERR="server answered with SMB2 only"
    else ERR="not an SMB1 reply (SMB1 likely disabled)"; fi
    return 1
  fi
  x=$(le32 "$R" 5)
  ((x == 0)) || { ERR=$(printf 'negotiate failed, NT status 0x%08x' "$x"); return 1; }
  NEG_RAW=$R; NEG_DOMAIN=""; NEG_SERVER=""; NEG_KEY=0
  NEG_WC=$(B "$R" 32)
  idx=$(le16 "$R" 33)
  if ((idx == 0xffff || idx >= ${#DIALECTS[@]})); then
    ERR="server rejected all SMB1 dialects"; return 1
  fi
  NEG_DIALECT=${DIALECTS[$idx]}
  uni=0; (($(le16 "$R" 10) & 0x8000)) && uni=1
  if ((NEG_WC == 17 && len >= 67)); then
    NEG_KEY=$(le32 "$R" $((33 + 15)))
    (($(le32 "$R" $((33 + 19))) & 0x4)) && uni=1      # CAP_UNICODE
    chlen=$(B "$R" $((33 + 33)))
    if ((67 + 2 <= len)); then
      bc=$(le16 "$R" 67)
      data=${R:69*2}; ((bc * 2 < ${#data})) && data=${data:0:bc*2}
      if ((chlen * 2 <= ${#data})); then
        mapfile -t S < <(splitstr "${data:chlen*2}" $uni 0)
        NEG_DOMAIN=${S[0]:-}; NEG_SERVER=${S[1]:-}
      fi
    fi
  elif ((NEG_WC == 13 && len >= 59)); then
    NEG_KEY=$(le32 "$R" $((33 + 14)))
  fi
  return 0
}

ST_OS=""; ST_LM=""; ST_DOM=""; ST_STATUS=0; ST_RAW=""
session_setup() { # $1 = account ("" or guest)
  local strs w data pkt len wc boff bc b uni S
  strs="$(str2hex "$1")0000$(str2hex Unix)00$(str2hex Samba)00"
  if ((NEG_WC == 17)); then # NT LM 0.12
    w="ff000000ffff02000000$(h32 "$NEG_KEY")010000000000000000000000"
  else                      # LANMAN dialects
    w="ff000000ffff02000000$(h32 "$NEG_KEY")010000000000"
  fi
  data="00$strs"            # 1-byte null password
  pkt="$(smb_hdr 73 0000)$(printf '%02x' $((${#w} / 4)))$w$(h16 $((${#data} / 2)))$data"
  smb_send "$pkt"
  smb_recv || return 1
  len=$((${#R} / 2))
  ((len >= 35)) || { ERR="short session setup reply"; return 1; }
  ST_RAW=$R; ST_STATUS=$(le32 "$R" 5); ST_OS=""; ST_LM=""; ST_DOM=""
  wc=$(B "$R" 32); boff=$((33 + wc * 2))
  ((boff + 2 <= len)) || return 0
  bc=$(le16 "$R" $boff)
  b=${R:(boff+2)*2}; ((bc * 2 < ${#b})) && b=${b:0:bc*2}
  uni=0; (($(le16 "$R" 10) & 0x8000)) && uni=1
  mapfile -t S < <(splitstr "$b" $uni $((boff + 2)))
  ST_OS=${S[0]:-}; ST_LM=${S[1]:-}; ST_DOM=${S[2]:-}
  return 0
}

# scan_raw finds "Samba x.y" in text or raw hex (NULs stripped -> UTF-16 too)
scan_raw() {
  { printf '%s\n%s\n' "$ST_LM" "$ST_OS"; hex2str "$ST_RAW"; echo; hex2str "$NEG_RAW"; } |
    grep -aoiE 'samba[ _-]?[0-9][0-9a-z.-]*' | head -n1
}

# ------------------------------------------------------------------- main --
# probe PORT -> 0 found, 1 nothing found, 2 error (in $ERR)
probe() {
  local port=$1 account label ver
  echo "[*] Trying $HOST:$port"
  for account in "" guest; do
    dial "$port" || return 2
    negotiate || { tcp_close; return 2; }
    if [ -z "$account" ]; then
      printf '    dialect      : %s\n' "$NEG_DIALECT"
      [ -n "$NEG_DOMAIN" ] && printf '    domain       : %s\n' "$NEG_DOMAIN"
      [ -n "$NEG_SERVER" ] && printf '    server name  : %s\n' "$NEG_SERVER"
    fi
    session_setup "$account"; local rc=$?
    tcp_close
    ((rc == 0)) || return 2
    label=anonymous; [ -n "$account" ] && label=guest
    vlog "$(printf '%s session setup status 0x%08x' "$label" "$ST_STATUS")"
    ver=$(scan_raw)
    if [ -n "$ST_OS$ST_LM$ver" ]; then
      printf '    native OS    : %s\n' "$ST_OS"
      printf '    native LanMan: %s\n' "$ST_LM"
      [ -n "$ST_DOM" ] && printf '    primary dom  : %s\n' "$ST_DOM"
      if [ -n "$ver" ]; then printf '\n[+] VERSION: %s\n' "$ver"
      else printf '\n[+] Server: %s / %s (no Samba version string)\n' "$ST_OS" "$ST_LM"; fi
      return 0
    fi
    printf '    %s session setup gave no strings (status 0x%08x)\n' "$label" "$ST_STATUS"
  done
  return 1
}

# Hard global watchdog: never run longer than this, whatever happens.
trap 'echo "[-] global timeout reached, giving up" >&2; exit 3' USR1
( sleep $((T * 12 + 5)); kill -USR1 $$ ) 2>/dev/null &
WD=$!
trap 'pkill -P $WD 2>/dev/null; kill $WD 2>/dev/null' EXIT

NAMES=("*SMBSERVER")
if node_status && [ -n "$NB_SERVER" ]; then
  echo "[*] NetBIOS name: $NB_SERVER  workgroup: $NB_WG"
  NAMES=("$NB_SERVER" "*SMBSERVER")
fi
[[ $HOST =~ ^[0-9.]+$ || $HOST == *:* ]] && NAMES+=("$HOST")

IFS=',' read -ra PLIST <<<"$PORTS"
for p in "${PLIST[@]}"; do
  p=${p// /}
  [[ $p =~ ^[0-9]+$ ]] || continue
  ERR=""
  probe "$p"; rc=$?
  ((rc == 0)) && exit 0
  ((rc == 2)) && echo "    failed: $ERR"
done
echo
echo "[-] No version found. If every port said SMB1 is disabled/refused,"
echo "    the server is modern Samba/Windows (not Samba 2.x)."
exit 1
