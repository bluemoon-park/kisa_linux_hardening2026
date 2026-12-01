#!/usr/bin/env bash
# ==============================================================================
# 파일명: kisa_linux_hardening.sh
# 설명  : KISA 주요정보통신기반시설 기술적 취약점 분석·평가 기준 기반
#         멀티 OS 통합 보안 진단 및 순차적 대화형(yes/no) 조치 스크립트
# 지원OS: Rocky Linux 8/9, RHEL 8/9, CentOS 7/8, Ubuntu 22.04, SUSE SLES 12/15
# 사용법:
#   sudo bash kisa_linux_hardening.sh               # 진단 후 취약 항목별 y/n 조치
#   sudo bash kisa_linux_hardening.sh --check-only  # 조치 없이 진단만 수행
# ==============================================================================

set -u

# ------------------------------------------------------------------------------
# 전역 변수 및 출력 색상 정의
# ------------------------------------------------------------------------------
CHECK_ONLY=0
if [[ "${1:-}" == "--check-only" ]]; then
    CHECK_ONLY=1
fi

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
BACKUP_DIR="/var/backups/kisa_hardening_${TIMESTAMP}"
LOG_FILE="/var/log/kisa_hardening_${TIMESTAMP}.log"

# 터미널 색상 (파이프/리다이렉션 환경이 아닐 때만 적용)
if [[ -t 1 ]]; then
    C_RED="\033[0;31m"
    C_GREEN="\033[0;32m"
    C_YELLOW="\033[0;33m"
    C_BLUE="\033[0;36m"
    C_BOLD="\033[1m"
    C_RESET="\033[0m"
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""; C_RESET=""
fi

OS_ID="unknown"
OS_NAME="Unknown Linux"
OS_VER=""
OS_VER_MAJOR="0"
OS_FAMILY="unknown"   # rhel | debian | suse
SSH_SVC="sshd"
FW_SVC="firewalld"
SU_BIN="/usr/bin/su"

# 점검 대상 항목 목록 (코드 순서대로 실행)
ITEM_CODES=(
    "U-01" "U-02" "U-03" "U-04" "U-05" "U-06" "U-08" "U-10" "U-12" "U-13"
    "U-14" "U-16" "U-18" "U-19" "U-21" "U-22" "U-24" "U-27" "U-28" "U-30"
    "U-37" "U-52" "U-54" "U-55" "U-58" "U-62" "U-63" "U-65" "U-67"
)

# 결과 저장용 연관 배열 (Bash 4+)
declare -A ITEM_TITLE
declare -A ITEM_STATUS
declare -A ITEM_REASON
declare -A ITEM_ACTION_DESC
declare -a VULN_CODES=()

CNT_GOOD=0
CNT_VULN=0
CNT_NA=0
CNT_FIXED=0
CNT_SKIPPED=0

# ------------------------------------------------------------------------------
# 공통 유틸리티 함수
# ------------------------------------------------------------------------------
log_msg() {
    local msg="$1"
    echo -e "$msg" | sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE"
}

print_and_log() {
    echo -e "$1"
    log_msg "$1"
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo -e "${C_RED}[오류] 이 스크립트는 root 권한(sudo)으로 실행해야 합니다.${C_RESET}"
        exit 1
    fi
}

init_env() {
    mkdir -p "$BACKUP_DIR" "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
}

# 파일 수정 전 원본을 디렉터리 구조 그대로 백업
backup_file() {
    local target="$1"
    if [[ -e "$target" ]]; then
        local dest="${BACKUP_DIR}${target}"
        mkdir -p "$(dirname "$dest")"
        if [[ ! -e "$dest" ]]; then
            cp -a "$target" "$dest"
        fi
    fi
}

# ------------------------------------------------------------------------------
# OS 자동 감지 (Rocky 8/9, RHEL 8/9, CentOS 7/8, Ubuntu 22, SLES 12/15)
# ------------------------------------------------------------------------------
detect_os() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        source /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_NAME="${PRETTY_NAME:-$ID}"
        OS_VER="${VERSION_ID:-0}"
        OS_VER_MAJOR="${OS_VER%%.*}"
    fi

    case "$OS_ID" in
        rocky|rhel|centos|almalinux|ol)
            OS_FAMILY="rhel"
            SSH_SVC="sshd"
            FW_SVC="firewalld"
            ;;
        ubuntu|debian)
            OS_FAMILY="debian"
            SSH_SVC="ssh"
            FW_SVC="ufw"
            ;;
        sles|opensuse*|sled)
            OS_FAMILY="suse"
            SSH_SVC="sshd"
            if [[ "$OS_VER_MAJOR" -le 12 ]]; then
                FW_SVC="SuSEfirewall2"
            else
                FW_SVC="firewalld"
            fi
            ;;
        *)
            echo -e "${C_YELLOW}[경고] 공식 검증되지 않은 OS($OS_ID)입니다. 표준 리눅스 경로로 진행합니다.${C_RESET}"
            OS_FAMILY="rhel"
            ;;
    esac

    # su 바이너리 경로 탐색 (배포판별로 /bin/su 또는 /usr/bin/su)
    if [[ -x /usr/bin/su ]]; then
        SU_BIN="/usr/bin/su"
    elif [[ -x /bin/su ]]; then
        SU_BIN="/bin/su"
    fi
}

# ------------------------------------------------------------------------------
# 항목 메타데이터(제목 및 조치 설명) 등록
# ------------------------------------------------------------------------------
init_metadata() {
    ITEM_TITLE["U-01"]="root 계정 원격 접속 제한"
    ITEM_ACTION_DESC["U-01"]="sshd 설정에 'PermitRootLogin no'를 적용하고 sshd -t 검증 후 SSH 서비스를 reload 합니다."

    ITEM_TITLE["U-02"]="비밀번호 복잡성 정책 설정"
    ITEM_ACTION_DESC["U-02"]="/etc/security/pwquality.conf에 최소 길이(8) 및 영문 대/소문자·숫자·특수문자 조합을 설정합니다."

    ITEM_TITLE["U-03"]="계정 잠금 임계값 설정"
    ITEM_ACTION_DESC["U-03"]="로그인 5회 실패 시 계정 잠금(faillock/pam_tally2)이 동작하도록 PAM 설정을 적용합니다."

    ITEM_TITLE["U-04"]="비밀번호 파일 보호 (/etc/shadow)"
    ITEM_ACTION_DESC["U-04"]="pwconv 명령으로 모든 계정 패스워드를 /etc/shadow로 암호화 분리합니다."

    ITEM_TITLE["U-05"]="root 이외의 UID '0' 계정 금지"
    ITEM_ACTION_DESC["U-05"]="보안상 임의 계정 삭제는 위험하므로 대상 계정을 확인 후 수동 조치 안내를 표시합니다."

    ITEM_TITLE["U-06"]="사용자 계정 su 기능 제한"
    ITEM_ACTION_DESC["U-06"]="PAM pam_wheel.so 활성화 및 su 바이너리 권한(4750, wheel/sudo 그룹)을 제한합니다."

    ITEM_TITLE["U-08"]="관리자 그룹(root) 최소 계정 포함"
    ITEM_ACTION_DESC["U-08"]="영향도 확인을 위해 root 그룹 내 추가 계정을 안내하고 수동 검토를 권장합니다."

    ITEM_TITLE["U-10"]="동일한 UID 중복 금지"
    ITEM_ACTION_DESC["U-10"]="파일 소유권 충돌 방지를 위해 중복 UID 계정을 출력하고 수동 변경을 안내합니다."

    ITEM_TITLE["U-12"]="세션 타임아웃 설정 (TMOUT)"
    ITEM_ACTION_DESC["U-12"]="/etc/profile.d/kisa-tmout.sh를 생성해 유휴 세션 600초(10분) 자동 종료를 설정합니다."

    ITEM_TITLE["U-13"]="패스워드 암호화 알고리즘 설정"
    ITEM_ACTION_DESC["U-13"]="/etc/login.defs의 ENCRYPT_METHOD를 SHA512(또는 YESCRYPT)로 설정합니다."

    ITEM_TITLE["U-14"]="root PATH 환경변수 '.' 포함 금지"
    ITEM_ACTION_DESC["U-14"]="현재 세션 PATH에 '.' 또는 빈 경로가 포함된 원인을 출력하고 프로필 수정을 안내합니다."

    ITEM_TITLE["U-16"]="/etc/passwd 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-16"]="/etc/passwd 소유자를 root로, 권한을 644로 설정합니다."

    ITEM_TITLE["U-18"]="/etc/shadow 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-18"]="/etc/shadow 소유자를 root로, 권한을 400(또는 000)으로 제한합니다."

    ITEM_TITLE["U-19"]="/etc/hosts 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-19"]="/etc/hosts 소유자를 root로, 권한을 600으로 제한합니다."

    ITEM_TITLE["U-21"]="rsyslog.conf 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-21"]="/etc/rsyslog.conf 소유자를 root로, 권한을 640으로 제한합니다."

    ITEM_TITLE["U-22"]="/etc/services 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-22"]="/etc/services 소유자를 root로, 권한을 644로 설정합니다."

    ITEM_TITLE["U-24"]="환경변수 파일 타인 쓰기 권한 제거"
    ITEM_ACTION_DESC["U-24"]="/etc/profile, bashrc 및 /root/.bash* 파일의 그룹/타인 쓰기 권한(go-w)을 제거합니다."

    ITEM_TITLE["U-27"]="r-command 신뢰 파일(.rhosts/hosts.equiv) 제거"
    ITEM_ACTION_DESC["U-27"]="/etc/hosts.equiv 및 .rhosts 파일을 백업 후 삭제합니다."

    ITEM_TITLE["U-28"]="호스트 방화벽 활성화 및 접근 제어"
    ITEM_ACTION_DESC["U-28"]="SSH(22/tcp) 포트를 먼저 허용한 뒤 OS 방화벽(firewalld/ufw/SuSEfirewall2)을 활성화합니다."

    ITEM_TITLE["U-30"]="UMASK 설정 (022 이상)"
    ITEM_ACTION_DESC["U-30"]="/etc/profile.d/kisa-umask.sh 및 /etc/login.defs에 UMASK 022를 적용합니다."

    ITEM_TITLE["U-37"]="cron 접근 제어 파일 권한 설정"
    ITEM_ACTION_DESC["U-37"]="/etc/cron.allow 또는 /etc/cron.deny 소유자를 root, 권한을 640으로 제한합니다."

    ITEM_TITLE["U-52"]="불필요한 Telnet 서비스 비활성화"
    ITEM_ACTION_DESC["U-52"]="telnet.socket / telnetd 서비스를 중지 및 비활성화(disable)합니다."

    ITEM_TITLE["U-54"]="불필요한 FTP 서비스 비활성화"
    ITEM_ACTION_DESC["U-54"]="vsftpd / proftpd 서비스를 중지 및 비활성화(disable)합니다."

    ITEM_TITLE["U-55"]="ftp 계정 로그인 쉘 제한"
    ITEM_ACTION_DESC["U-55"]="ftp 계정의 로그인 쉘을 /usr/sbin/nologin(또는 /bin/false)으로 변경합니다."

    ITEM_TITLE["U-58"]="불필요한 SNMP 서비스 비활성화"
    ITEM_ACTION_DESC["U-58"]="snmpd 서비스를 중지 및 비활성화(disable)합니다."

    ITEM_TITLE["U-62"]="로그인 시 경고 메시지(배너) 설정"
    ITEM_ACTION_DESC["U-62"]="/etc/motd 및 /etc/issue.net에 비인가 접근 경고 문구를 설정합니다."

    ITEM_TITLE["U-63"]="/etc/sudoers 파일 소유자 및 권한"
    ITEM_ACTION_DESC["U-63"]="/etc/sudoers 소유자를 root로, 권한을 440으로 설정합니다."

    ITEM_TITLE["U-65"]="NTP / 시간 동기화 서비스 활성화"
    ITEM_ACTION_DESC["U-65"]="chronyd(또는 systemd-timesyncd) 서비스를 활성화 및 시작합니다."

    ITEM_TITLE["U-67"]="/var/log 디렉터리 권한 설정"
    ITEM_ACTION_DESC["U-67"]="/var/log 디렉터리 소유자를 root로, 권한을 755 이하로 설정합니다."
}

# ------------------------------------------------------------------------------
# 개별 항목 점검(check_*) 및 조치(fix_*) 함수
# 반환 규약: "GOOD|사유" 또는 "VULN|사유" 또는 "NA|사유"
# ------------------------------------------------------------------------------

# [U-01] root 계정 원격 접속 제한
get_sshd_config_files() {
    local files=()
    [[ -f /etc/ssh/sshd_config ]] && files+=("/etc/ssh/sshd_config")
    [[ -f /usr/etc/ssh/sshd_config ]] && files+=("/usr/etc/ssh/sshd_config")
    for f in /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$f" ]] && files+=("$f")
    done
    echo "${files[*]}"
}

check_U01() {
    if ! systemctl is-active "$SSH_SVC" >/dev/null 2>&1; then
        echo "GOOD|SSH 서비스($SSH_SVC) 미실행"
        return
    fi
    local main_cfg="/etc/ssh/sshd_config"
    local val=""
    # sshd -T 명령이 지원되면 실제 적용된 유효 설정을 우선 확인
    if command -v sshd >/dev/null 2>&1; then
        val="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2}' | tail -1)"
    fi
    # 본문 명시 여부도 함께 점검 (일부 점검 스크립트 호환)
    local main_val=""
    if [[ -f "$main_cfg" ]]; then
        main_val="$(grep -E '^[[:space:]]*PermitRootLogin[[:space:]]+' "$main_cfg" | awk '{print $2}' | tail -1)"
    fi

    if [[ "$val" == "no" && "$main_val" == "no" ]]; then
        echo "GOOD|PermitRootLogin no 적용됨 (유효값 및 sshd_config 본문 일치)"
    elif [[ "$val" == "no" && -z "$main_val" ]]; then
        echo "VULN|sshd -T는 no이나 /etc/ssh/sshd_config 본문에 PermitRootLogin no 미명시"
    else
        echo "VULN|PermitRootLogin=${val:-미설정} (no 필요)"
    fi
}

fix_U01() {
    local main_cfg="/etc/ssh/sshd_config"
    if [[ ! -f "$main_cfg" && -f /usr/etc/ssh/sshd_config ]]; then
        mkdir -p /etc/ssh
        cp -a /usr/etc/ssh/sshd_config "$main_cfg"
    fi
    backup_file "$main_cfg"
    if grep -qE '^[#[:space:]]*PermitRootLogin[[:space:]]+' "$main_cfg"; then
        sed -i -E 's/^[#[:space:]]*PermitRootLogin[[:space:]]+.*/PermitRootLogin no/' "$main_cfg"
    else
        echo -e "\nPermitRootLogin no" >> "$main_cfg"
    fi
    if sshd -t 2>/dev/null; then
        systemctl reload "$SSH_SVC"
        return 0
    else
        cp -a "${BACKUP_DIR}${main_cfg}" "$main_cfg"
        echo -e "${C_RED}  -> sshd -t 문법 검증 실패로 원본 복원됨${C_RESET}"
        return 1
    fi
}

# [U-02] 비밀번호 복잡성 설정
check_U02() {
    local pwq="/etc/security/pwquality.conf"
    if [[ -f "$pwq" ]]; then
        local minlen
        minlen="$(grep -E '^[[:space:]]*minlen[[:space:]]*=' "$pwq" | awk -F= '{print $2}' | tr -d ' ' | tail -1)"
        if [[ -n "$minlen" && "$minlen" -ge 8 ]]; then
            if [[ "$OS_FAMILY" == "debian" ]]; then
                if grep -q "pam_pwquality.so" /etc/pam.d/common-password 2>/dev/null; then
                    echo "GOOD|pwquality.conf minlen=$minlen 및 PAM 연동됨"
                    return
                else
                    echo "VULN|pwquality.conf는 설정됐으나 /etc/pam.d/common-password 연동 미흡"
                    return
                fi
            fi
            echo "GOOD|pwquality.conf minlen=$minlen 설정됨"
            return
        fi
    fi
    echo "VULN|패스워드 복잡성 정책(minlen>=8) 미설정"
}

fix_U02() {
    local pwq="/etc/security/pwquality.conf"
    if [[ ! -f "$pwq" ]]; then
        case "$OS_FAMILY" in
            debian) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpam-pwquality ;;
            rhel)   command -v dnf >/dev/null && dnf install -y -q libpwquality || yum install -y -q libpwquality ;;
            suse)   zypper -n install -y libpwquality1 >/dev/null 2>&1 || true ;;
        esac
    fi
    backup_file "$pwq"
    touch "$pwq"
    for kv in "minlen = 8" "dcredit = -1" "ucredit = -1" "lcredit = -1" "ocredit = -1"; do
        local key="${kv%% =*}"
        if grep -qE "^[#[:space:]]*${key}[[:space:]]*=" "$pwq"; then
            sed -i -E "s/^[#[:space:]]*${key}[[:space:]]*=.*/${kv}/" "$pwq"
        else
            echo "$kv" >> "$pwq"
        fi
    done
    return 0
}

# [U-03] 계정 잠금 임계값 설정
check_U03() {
    # EL8/9 faillock.conf 확인
    if [[ -f /etc/security/faillock.conf ]]; then
        local deny
        deny="$(grep -E '^[[:space:]]*deny[[:space:]]*=' /etc/security/faillock.conf | awk -F= '{print $2}' | tr -d ' ' | tail -1)"
        if [[ -n "$deny" && "$deny" -gt 0 && "$deny" -le 10 ]]; then
            echo "GOOD|faillock.conf deny=$deny 설정됨"
            return
        fi
    fi
    # PAM 파일 직접 설정 확인 (EL7, Ubuntu, SLES)
    for pf in /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-auth; do
        if [[ -f "$pf" ]] && grep -v '^[[:space:]]*#' "$pf" | grep -qE "pam_(faillock|tally2)\.so.*deny=[0-9]+"; then
            echo "GOOD|$pf 에 계정 잠금 임계값 설정됨"
            return
        fi
    done
    echo "VULN|계정 잠금 임계값(deny<=10) 미설정"
}

fix_U03() {
    if [[ "$OS_FAMILY" == "rhel" && "$OS_VER_MAJOR" -ge 8 ]]; then
        if command -v authselect >/dev/null 2>&1; then
            authselect enable-feature with-faillock >/dev/null 2>&1 || true
        fi
        local fc="/etc/security/faillock.conf"
        backup_file "$fc"
        touch "$fc"
        for kv in "deny = 5" "unlock_time = 120" "fail_interval = 900"; do
            local key="${kv%% =*}"
            if grep -qE "^[#[:space:]]*${key}[[:space:]]*=" "$fc"; then
                sed -i -E "s/^[#[:space:]]*${key}[[:space:]]*=.*/${kv}/" "$fc"
            else
                echo "$kv" >> "$fc"
            fi
        done
        return 0
    elif [[ "$OS_FAMILY" == "debian" ]]; then
        local ca="/etc/pam.d/common-auth"
        backup_file "$ca"
        if ! grep -q "pam_faillock.so" "$ca"; then
            sed -i '1i auth required pam_faillock.so preauth silent deny=5 unlock_time=120' "$ca"
            echo "auth [default=die] pam_faillock.so authfail deny=5 unlock_time=120" >> "$ca"
            echo "account required pam_faillock.so" >> /etc/pam.d/common-account 2>/dev/null || true
        fi
        return 0
    else
        # EL7 또는 SUSE (pam_tally2 / pam_faillock)
        local target_pam="/etc/pam.d/common-auth"
        [[ "$OS_FAMILY" == "rhel" ]] && target_pam="/etc/pam.d/system-auth"
        backup_file "$target_pam"
        local mod="pam_tally2.so"
        [[ -f /lib64/security/pam_faillock.so || -f /usr/lib64/security/pam_faillock.so ]] && mod="pam_faillock.so"
        if ! grep -q "$mod" "$target_pam"; then
            sed -i "1i auth required ${mod} deny=5 unlock_time=120" "$target_pam"
        fi
        return 0
    fi
}

# [U-04] 비밀번호 파일 보호
check_U04() {
    if [[ ! -f /etc/shadow ]]; then
        echo "VULN|/etc/shadow 파일 없음"
        return
    fi
    if awk -F: '$2 != "x" {print $1}' /etc/passwd | grep -q .; then
        echo "VULN|/etc/passwd에 shadow 미사용 계정 존재"
        return
    fi
    echo "GOOD|shadow 패스워드 사용 중"
}

fix_U04() {
    backup_file /etc/passwd
    backup_file /etc/shadow
    pwconv
}

# [U-05] root 이외 UID 0 금지
check_U05() {
    local u
    u="$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd | xargs)"
    if [[ -n "$u" ]]; then
        echo "VULN|root 외 UID 0 계정 존재: $u"
    else
        echo "GOOD|root 외 UID 0 계정 없음"
    fi
}

fix_U05() {
    echo -e "${C_YELLOW}  -> UID 0 계정 변경은 시스템 영향도가 크므로 아래 계정을 수동으로 점검/조치하세요:${C_RESET}"
    awk -F: '$3 == 0 && $1 != "root" {print "     계정:", $1}' /etc/passwd
    return 1
}

# [U-06] su 기능 제한
check_U06() {
    local pam_ok=0 perm_ok=0
    if [[ -f /etc/pam.d/su ]] && grep -v '^[[:space:]]*#' /etc/pam.d/su | grep -q "pam_wheel.so"; then
        pam_ok=1
    fi
    if [[ -f "$SU_BIN" ]]; then
        local p g
        p="$(stat -c "%a" "$SU_BIN")"
        g="$(stat -c "%G" "$SU_BIN")"
        if [[ "$p" == "4750" && ( "$g" == "wheel" || "$g" == "sudo" ) ]]; then
            perm_ok=1
        fi
    fi
    if [[ "$pam_ok" -eq 1 && "$perm_ok" -eq 1 ]]; then
        echo "GOOD|PAM pam_wheel.so 및 $SU_BIN 권한(4750) 제한됨"
    else
        echo "VULN|su 제한 미흡 (PAM=$pam_ok, 바이너리권한4750=$perm_ok)"
    fi
}

fix_U06() {
    local pam_su="/etc/pam.d/su"
    local grp_name="wheel"
    if [[ "$OS_FAMILY" == "debian" ]] && getent group sudo >/dev/null 2>&1; then
        grp_name="sudo"
    else
        getent group wheel >/dev/null 2>&1 || groupadd wheel
    fi
    backup_file "$pam_su"
    if [[ -f "$pam_su" ]]; then
        if grep -qE '^#[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' "$pam_su"; then
            sed -i -E 's/^#[[:space:]]*(auth[[:space:]]+required[[:space:]]+pam_wheel\.so.*)/\1/' "$pam_su"
        elif ! grep -v '^[[:space:]]*#' "$pam_su" | grep -q "pam_wheel.so"; then
            if [[ "$grp_name" == "sudo" ]]; then
                echo "auth required pam_wheel.so use_uid group=sudo" >> "$pam_su"
            else
                echo "auth required pam_wheel.so use_uid" >> "$pam_su"
            fi
        fi
    fi
    backup_file "$SU_BIN"
    chgrp "$grp_name" "$SU_BIN"
    chmod 4750 "$SU_BIN"
    return 0
}

# [U-08] 관리자 그룹 최소 계정 포함
check_U08() {
    local m
    m="$(grep '^root:' /etc/group | cut -d: -f4)"
    if [[ -z "$m" ]]; then
        echo "GOOD|root 그룹에 불필요한 추가 계정 없음"
    else
        echo "VULN|root 그룹 추가 구성원 존재: $m"
    fi
}

fix_U08() {
    echo -e "${C_YELLOW}  -> /etc/group 내 root 그룹 구성원을 확인 후 불필요 계정을 제거하세요 (예: gpasswd -d <계정> root).${C_RESET}"
    return 1
}

# [U-10] 동일한 UID 금지
check_U10() {
    local dups
    dups="$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | xargs)"
    if [[ -n "$dups" ]]; then
        echo "VULN|중복 UID 존재: $dups"
    else
        echo "GOOD|중복 UID 없음"
    fi
}

fix_U10() {
    echo -e "${C_YELLOW}  -> 중복 UID 변경은 파일 소유권 재설정이 필요하므로 수동 조치하세요:${C_RESET}"
    awk -F: '{print $1, $3}' /etc/passwd | sort -k2 -n
    return 1
}

# [U-12] 세션 타임아웃 설정
check_U12() {
    local val
    val="$(grep -hE '^[[:space:]]*(export[[:space:]]+)?TMOUT=' /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh 2>/dev/null | awk -F= '{print $2}' | tr -dc '0-9\n' | tail -1)"
    if [[ -n "$val" && "$val" -gt 0 && "$val" -le 600 ]]; then
        echo "GOOD|TMOUT=${val}초 설정됨"
    else
        echo "VULN|TMOUT 미설정 또는 600초 초과 (${val:-미설정})"
    fi
}

fix_U12() {
    local tf="/etc/profile.d/kisa-tmout.sh"
    backup_file "$tf"
    cat > "$tf" <<'EOF'
TMOUT=600
export TMOUT
EOF
    chmod 644 "$tf"
    return 0
}

# [U-13] 패스워드 암호화 알고리즘
check_U13() {
    local method
    method="$(grep -E '^[[:space:]]*ENCRYPT_METHOD[[:space:]]+' /etc/login.defs 2>/dev/null | awk '{print $2}' | tail -1)"
    if [[ "$method" == "SHA512" || "$method" == "YESCRYPT" ]]; then
        echo "GOOD|ENCRYPT_METHOD=$method"
    else
        echo "VULN|ENCRYPT_METHOD=${method:-미설정} (SHA512/YESCRYPT 권장)"
    fi
}

fix_U13() {
    local ld="/etc/login.defs"
    backup_file "$ld"
    if grep -qE '^[#[:space:]]*ENCRYPT_METHOD[[:space:]]+' "$ld"; then
        sed -i -E 's/^[#[:space:]]*ENCRYPT_METHOD[[:space:]]+.*/ENCRYPT_METHOD SHA512/' "$ld"
    else
        echo "ENCRYPT_METHOD SHA512" >> "$ld"
    fi
    return 0
}

# [U-14] PATH 환경변수 '.' 포함 금지
check_U14() {
    if echo "$PATH" | grep -qE '(^:|::|:\.|^\.:|:$)'; then
        echo "VULN|현재 PATH에 '.' 또는 빈 경로 포함: $PATH"
    else
        echo "GOOD|PATH에 '.' 미포함"
    fi
}

fix_U14() {
    echo -e "${C_YELLOW}  -> /etc/profile 또는 ~/.bash_profile에서 PATH 내 '.' 또는 '::' 항목을 수동 제거하세요.${C_RESET}"
    return 1
}

# 파일 소유자/권한 공통 점검 및 조치 헬퍼
check_perm_helper() {
    local f="$1" max_perm="$2" req_owner="$3" allow_zero="${4:-0}"
    if [[ ! -e "$f" ]]; then
        echo "NA|파일 미존재 ($f)"
        return
    fi
    local p o
    p="$(stat -c "%a" "$f")"
    o="$(stat -c "%U" "$f")"
    if [[ "$o" == "$req_owner" ]] && ( [[ "$p" -le "$max_perm" ]] || ( [[ "$allow_zero" -eq 1 && "$p" == "0" ]] ) ); then
        echo "GOOD|소유자:$o 권한:$p"
    else
        echo "VULN|소유자:$o 권한:$p (기준: $req_owner / ${max_perm} 이하)"
    fi
}

fix_perm_helper() {
    local f="$1" perm="$2" owner="$3"
    backup_file "$f"
    chown "$owner" "$f"
    chmod "$perm" "$f"
}

check_U16() { check_perm_helper "/etc/passwd" 644 "root"; }
fix_U16()   { fix_perm_helper "/etc/passwd" 644 "root"; }

check_U18() { check_perm_helper "/etc/shadow" 400 "root" 1; }
fix_U18()   { fix_perm_helper "/etc/shadow" 400 "root"; }

check_U19() { check_perm_helper "/etc/hosts" 600 "root"; }
fix_U19()   { fix_perm_helper "/etc/hosts" 600 "root"; }

check_U21() { check_perm_helper "/etc/rsyslog.conf" 640 "root"; }
fix_U21()   { fix_perm_helper "/etc/rsyslog.conf" 640 "root"; }

check_U22() { check_perm_helper "/etc/services" 644 "root"; }
fix_U22()   { fix_perm_helper "/etc/services" 644 "root"; }

# [U-24] 환경변수 파일 타인/그룹 쓰기 권한 점검
check_U24() {
    local bad=()
    for f in /etc/profile /etc/bashrc /etc/bash.bashrc /root/.bashrc /root/.bash_profile /root/.profile; do
        if [[ -f "$f" ]]; then
            local p
            p="$(stat -c "%a" "$f")"
            # 소유자 외 쓰기 비트(2,3,6,7)가 그룹/타인 자리에 있는지 확인
            if [[ $(( 8#$p & 8#022 )) -ne 0 ]]; then
                bad+=("$f($p)")
            fi
        fi
    done
    if [[ ${#bad[@]} -eq 0 ]]; then
        echo "GOOD|주요 시스템/root 환경변수 파일 권한 양호"
    else
        echo "VULN|쓰기 권한 과다 파일: ${bad[*]}"
    fi
}

fix_U24() {
    for f in /etc/profile /etc/bashrc /etc/bash.bashrc /root/.bashrc /root/.bash_profile /root/.profile; do
        if [[ -f "$f" ]]; then
            backup_file "$f"
            chmod go-w "$f"
        fi
    done
}

# [U-27] r-command 파일 점검
check_U27() {
    local found=()
    [[ -f /etc/hosts.equiv ]] && found+=("/etc/hosts.equiv")
    [[ -f /root/.rhosts ]] && found+=("/root/.rhosts")
    for d in /home/*; do
        [[ -f "$d/.rhosts" ]] && found+=("$d/.rhosts")
    done
    if [[ ${#found[@]} -eq 0 ]]; then
        echo "GOOD|r-command 신뢰 파일 없음"
    else
        echo "VULN|r-command 파일 존재: ${found[*]}"
    fi
}

fix_U27() {
    for f in /etc/hosts.equiv /root/.rhosts /home/*/.rhosts; do
        if [[ -f "$f" ]]; then
            backup_file "$f"
            rm -f "$f"
        fi
    done
}

# [U-28] 호스트 방화벽 활성화 여부
check_U28() {
    if [[ "$OS_FAMILY" == "debian" ]]; then
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            echo "GOOD|ufw 방화벽 활성화됨"
        else
            echo "VULN|ufw 방화벽 비활성화 상태"
        fi
    elif [[ "$FW_SVC" == "SuSEfirewall2" ]]; then
        if systemctl is-active SuSEfirewall2 >/dev/null 2>&1; then
            echo "GOOD|SuSEfirewall2 활성화됨"
        else
            echo "VULN|SuSEfirewall2 비활성화 상태"
        fi
    else
        if systemctl is-active firewalld >/dev/null 2>&1; then
            echo "GOOD|firewalld 방화벽 활성화됨"
        else
            echo "VULN|firewalld 방화벽 비활성화 상태"
        fi
    fi
}

fix_U28() {
    # 중요: SSH 원격 접속 단절을 막기 위해 반드시 SSH(22/tcp)를 먼저 허용한 뒤 활성화
    if [[ "$OS_FAMILY" == "debian" ]]; then
        ufw allow 22/tcp >/dev/null 2>&1 || true
        ufw --force enable
    elif [[ "$FW_SVC" == "SuSEfirewall2" ]]; then
        systemctl enable --now SuSEfirewall2
    else
        systemctl enable --now firewalld
        firewall-cmd --permanent --add-service=ssh >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
}

# [U-30] UMASK 설정
check_U30() {
    local val
    val="$(grep -hE '^[[:space:]]*(umask|UMASK)[[:space:]]+' /etc/profile /etc/login.defs /etc/profile.d/*.sh 2>/dev/null | awk '{print $NF}' | tail -1)"
    if [[ "$val" == "022" || "$val" == "027" || "$val" == "0022" || "$val" == "0027" ]]; then
        echo "GOOD|UMASK=$val 설정됨"
    else
        echo "VULN|UMASK=${val:-미설정} (022 또는 027 필요)"
    fi
}

fix_U30() {
    local uf="/etc/profile.d/kisa-umask.sh"
    backup_file "$uf"
    echo "umask 022" > "$uf"
    chmod 644 "$uf"
    if [[ -f /etc/login.defs ]]; then
        backup_file /etc/login.defs
        if grep -qE '^[#[:space:]]*UMASK[[:space:]]+' /etc/login.defs; then
            sed -i -E 's/^[#[:space:]]*UMASK[[:space:]]+.*/UMASK           022/' /etc/login.defs
        else
            echo "UMASK           022" >> /etc/login.defs
        fi
    fi
}

# [U-37] cron 접근 제어 파일 권한
check_U37() {
    if [[ -f /etc/cron.allow ]]; then
        check_perm_helper "/etc/cron.allow" 640 "root"
    elif [[ -f /etc/cron.deny ]]; then
        check_perm_helper "/etc/cron.deny" 640 "root"
    else
        echo "GOOD|cron 접근제어 파일 없음 (기본 root 중심 제한)"
    fi
}

fix_U37() {
    [[ -f /etc/cron.allow ]] && fix_perm_helper "/etc/cron.allow" 640 "root"
    [[ -f /etc/cron.deny ]] && fix_perm_helper "/etc/cron.deny" 640 "root"
}

# 서비스 비활성화 공통 헬퍼
check_svc_disabled() {
    local found_active=""
    for s in "$@"; do
        if systemctl is-active "$s" >/dev/null 2>&1; then
            found_active+="$s "
        fi
    done
    if [[ -n "$found_active" ]]; then
        echo "VULN|불필요 서비스 실행 중: $found_active"
    else
        echo "GOOD|해당 서비스 미설치 또는 비활성"
    fi
}

fix_svc_disabled() {
    for s in "$@"; do
        if systemctl list-unit-files "$s*" >/dev/null 2>&1; then
            systemctl disable --now "$s" >/dev/null 2>&1 || true
        fi
    done
}

check_U52() { check_svc_disabled telnet.socket telnetd; }
fix_U52()   { fix_svc_disabled telnet.socket telnetd; }

check_U54() { check_svc_disabled vsftpd proftpd pure-ftpd; }
fix_U54()   { fix_svc_disabled vsftpd proftpd pure-ftpd; }

# [U-55] ftp 계정 쉘 제한
check_U55() {
    if ! grep -q '^ftp:' /etc/passwd; then
        echo "GOOD|ftp 계정 없음"
        return
    fi
    local sh
    sh="$(awk -F: '$1=="ftp"{print $7}' /etc/passwd)"
    if [[ "$sh" == "/usr/sbin/nologin" || "$sh" == "/bin/false" ]]; then
        echo "GOOD|ftp 계정 쉘 제한됨 ($sh)"
    else
        echo "VULN|ftp 계정 쉘 확인 필요 ($sh)"
    fi
}

fix_U55() {
    backup_file /etc/passwd
    local nologin_bin="/usr/sbin/nologin"
    [[ ! -x "$nologin_bin" ]] && nologin_bin="/bin/false"
    usermod -s "$nologin_bin" ftp
}

check_U58() { check_svc_disabled snmpd; }
fix_U58()   { fix_svc_disabled snmpd; }

# [U-62] 로그인 경고 메시지 설정
check_U62() {
    if [[ -s /etc/motd && -s /etc/issue.net ]]; then
        echo "GOOD|로그인 경고 배너(/etc/motd, /etc/issue.net) 존재"
    else
        echo "VULN|/etc/motd 또는 /etc/issue.net 내용 비어 있음"
    fi
}

fix_U62() {
    local banner="Authorized users only. All activity may be monitored and reported."
    for f in /etc/motd /etc/issue.net; do
        backup_file "$f"
        echo "$banner" > "$f"
        chmod 644 "$f"
    done
}

# [U-63] sudoers 권한 설정
check_U63() { check_perm_helper "/etc/sudoers" 440 "root"; }
fix_U63()   { fix_perm_helper "/etc/sudoers" 440 "root"; }

# [U-65] NTP/시간 동기화 설정
check_U65() {
    if systemctl is-active chronyd >/dev/null 2>&1 || systemctl is-active chrony >/dev/null 2>&1 || systemctl is-active systemd-timesyncd >/dev/null 2>&1 || systemctl is-active ntpd >/dev/null 2>&1; then
        echo "GOOD|시간 동기화 서비스 동작 중"
    else
        echo "VULN|시간 동기화 서비스(chronyd/timesyncd) 미동작"
    fi
}

fix_U65() {
    if systemctl list-unit-files chronyd.service >/dev/null 2>&1; then
        systemctl enable --now chronyd
    elif systemctl list-unit-files chrony.service >/dev/null 2>&1; then
        systemctl enable --now chrony
    elif systemctl list-unit-files systemd-timesyncd.service >/dev/null 2>&1; then
        systemctl enable --now systemd-timesyncd
    else
        echo -e "${C_YELLOW}  -> chrony 또는 systemd-timesyncd 패키지를 설치 후 활성화하세요.${C_RESET}"
        return 1
    fi
}

# [U-67] /var/log 디렉터리 권한
check_U67() { check_perm_helper "/var/log" 755 "root"; }
fix_U67()   { fix_perm_helper "/var/log" 755 "root"; }

# ------------------------------------------------------------------------------
# 1단계: 전체 항목 진단 실행 및 결과 출력
# ------------------------------------------------------------------------------
run_assessment() {
    print_and_log "\n========================================================================"
    print_and_log " KISA Linux 보안 취약점 통합 진단 리포트"
    print_and_log " - 호스트명 : $(hostname)"
    print_and_log " - 운영체제 : ${OS_NAME} (계열: ${OS_FAMILY})"
    print_and_log " - 진단일시 : $(date '+%Y-%m-%d %H:%M:%S')"
    print_and_log "========================================================================"

    local fn_name res status reason
    for code in "${ITEM_CODES[@]}"; do
        fn_name="check_${code//-}"
        res="$($fn_name)"
        status="${res%%|*}"
        reason="${res#*|}"

        ITEM_STATUS["$code"]="$status"
        ITEM_REASON["$code"]="$reason"

        case "$status" in
            GOOD)
                ((CNT_GOOD++))
                print_and_log "${C_GREEN}[양호]${C_RESET} ${code} | ${ITEM_TITLE[$code]} -> ${reason}"
                ;;
            VULN)
                ((CNT_VULN++))
                VULN_CODES+=("$code")
                print_and_log "${C_RED}[취약]${C_RESET} ${code} | ${ITEM_TITLE[$code]} -> ${reason}"
                ;;
            NA)
                ((CNT_NA++))
                print_and_log "${C_YELLOW}[해당없음]${C_RESET} ${code} | ${ITEM_TITLE[$code]} -> ${reason}"
                ;;
        esac
    done

    print_and_log "------------------------------------------------------------------------"
    print_and_log " 진단 요약: 총 ${#ITEM_CODES[@]}개 | ${C_GREEN}양호 ${CNT_GOOD}${C_RESET} | ${C_RED}취약 ${CNT_VULN}${C_RESET} | ${C_YELLOW}해당없음 ${CNT_NA}${C_RESET}"
    print_and_log " 로그 파일: ${LOG_FILE}"
    print_and_log "========================================================================\n"
}

# ------------------------------------------------------------------------------
# 2단계: 취약 항목별 순차적 대화형(yes/no) 조치
# ------------------------------------------------------------------------------
run_interactive_remediation() {
    if [[ ${#VULN_CODES[@]} -eq 0 ]]; then
        print_and_log "${C_GREEN}[완료] 모든 점검 항목이 양호 상태입니다. 추가 조치가 필요하지 않습니다.${C_RESET}"
        return
    fi

    if [[ "$CHECK_ONLY" -eq 1 ]]; then
        print_and_log "${C_BLUE}[안내] --check-only 모드로 실행되어 조치를 수행하지 않고 종료합니다.${C_RESET}"
        return
    fi

    print_and_log "${C_BOLD}[2단계] 취약으로 판정된 ${#VULN_CODES[@]}개 항목에 대해 순차적 조치를 시작합니다.${C_RESET}"
    print_and_log "원본 백업 위치: ${BACKUP_DIR}\n"

    local idx=0 total=${#VULN_CODES[@]} ans
    for code in "${VULN_CODES[@]}"; do
        ((idx++))
        echo -e "${C_BLUE}------------------------------------------------------------------------${C_RESET}"
        echo -e "${C_BOLD}[${idx}/${total}] ${code} - ${ITEM_TITLE[$code]}${C_RESET}"
        echo -e " - 현재 상태 : ${C_RED}${ITEM_REASON[$code]}${C_RESET}"
        echo -e " - 조치 내용 : ${ITEM_ACTION_DESC[$code]}"

        while true; do
            read -r -p " -> 이 항목에 보안 조치를 적용하시겠습니까? [y(적용) / n(건너뛰기) / q(종료)]: " ans
            case "${ans,,}" in
                y|yes)
                    local fix_fn="fix_${code//-}"
                    local chk_fn="check_${code//-}"
                    if "$fix_fn"; then
                        local post_res post_st post_rsn
                        post_res="$($chk_fn)"
                        post_st="${post_res%%|*}"
                        post_rsn="${post_res#*|}"
                        if [[ "$post_st" == "GOOD" ]]; then
                            ((CNT_FIXED++))
                            print_and_log " ${C_GREEN}[조치 성공 -> 양호]${C_RESET} ${code}: ${post_rsn}"
                        else
                            print_and_log " ${C_YELLOW}[조치 후 재확인 필요]${C_RESET} ${code}: ${post_rsn}"
                        fi
                    else
                        print_and_log " ${C_RED}[조치 미적용/실패]${C_RESET} ${code} (수동 확인 필요)"
                    fi
                    break
                    ;;
                n|no)
                    ((CNT_SKIPPED++))
                    print_and_log " ${C_YELLOW}[건너뜀]${C_RESET} ${code} 항목을 현 상태로 유지합니다."
                    break
                    ;;
                q|quit)
                    print_and_log "\n${C_YELLOW}[중단] 사용자 요청에 의해 대화형 조치를 종료합니다.${C_RESET}"
                    return
                    ;;
                *)
                    echo "   y, n 또는 q 중 하나를 입력해 주세요."
                    ;;
            esac
        done
    done
}

print_final_summary() {
    if [[ "$CHECK_ONLY" -eq 1 || ${#VULN_CODES[@]} -eq 0 ]]; then
        return
    fi
    print_and_log "\n========================================================================"
    print_and_log " 최종 보안 조치 요약"
    print_and_log " - 초기 취약 항목 : ${CNT_VULN}건"
    print_and_log " - 조치 완료(양호): ${CNT_FIXED}건"
    print_and_log " - 사용자 건너뜀  : ${CNT_SKIPPED}건"
    print_and_log " - 백업 디렉터리  : ${BACKUP_DIR}"
    print_and_log " - 상세 실행 로그 : ${LOG_FILE}"
    print_and_log "========================================================================"
}

# ------------------------------------------------------------------------------
# 메인 실행 흐름
# ------------------------------------------------------------------------------
main() {
    require_root
    init_env
    detect_os
    init_metadata
    run_assessment
    run_interactive_remediation
    print_final_summary
}

main "$@"
