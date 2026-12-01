# 멀티 OS 지원 KISA 리눅스 보안 점검 및 대화형 조치 스크립트 구현 계획

## 1. 목표 및 산출물
- **대상 파일**: [kisa_linux_hardening.sh](../kisa_linux_hardening.sh)
- **지원 OS (9종)**:
  - **RHEL 계열**: Rocky Linux 8 / 9, RHEL 8 / 9, CentOS 7 / 8
  - **Ubuntu 계열**: Ubuntu 22.04 LTS
  - **SUSE 계열**: SUSE SLES 12 / 15
- **실행 방식**: 각 리눅스 서버 내부에서 `sudo bash kisa_linux_hardening.sh`로 직접 실행
  - 옵션 지원: `--check-only` (조치 없이 양호/취약 진단만 수행)

---

## 2. 스크립트 아키텍처 및 실행 흐름

### 1단계: OS 자동 감지 및 환경 초기화
- `/etc/os-release`를 파싱하여 `OS_FAMILY` (`rhel`, `debian`, `suse`), `OS_ID`, `OS_VERSION_MAJOR`를 자동 판별합니다.
- `root` 권한(`id -u -eq 0`)을 확인하고, 백업 디렉터리(`/var/backups/kisa_hardening_<타임스탬프>`)와 실행 로그(`/var/log/kisa_hardening_<타임스탬프>.log`)를 생성합니다.

### 2단계: OS 계열별 맞춤형 취약점 진단 (`양호` / `취약` / `해당없음`)
이번 프로젝트에서 검증한 KISA 주요정보통신기반시설 가이드 + `vulnerability_check_sh.sh` 기준을 통합하여 아래 핵심 항목을 OS 특성에 맞게 정확히 점검합니다.

| 구분 | 점검 항목 | OS 계열별 차이 처리 |
| :--- | :--- | :--- |
| **계정 관리** | `U-01` root 원격 접속 제한 | `sshd_config` 본문 및 `sshd_config.d/` 통합 확인 (Ubuntu는 `ssh` 서비스, SLES 15는 `/usr/etc/ssh/` 고려) |
| | `U-02` 패스워드 복잡성 설정 | RHEL/SUSE: `/etc/security/pwquality.conf`, Ubuntu: `pwquality.conf` + `/etc/pam.d/common-password` |
| | `U-03` 계정 잠금 임계값 설정 | EL8/9: `faillock.conf` + `authselect`, EL7/SLES12: `pam_tally2`/`pam_faillock`, Ubuntu 22/SLES 15: `common-auth` 내 `pam_faillock` |
| | `U-04` 패스워드 파일 보호 (`/etc/shadow`) | 공통 |
| | `U-05` root 외 UID 0 금지 | 공통 |
| | `U-06` `su` 기능 제한 | PAM `pam_wheel.so` + `/usr/bin/su` (또는 `/bin/su`) 권한 `4750` (`wheel` 그룹) 확인 |
| | `U-08` `root` 그룹 최소 계정 | 공통 |
| | `U-10` 중복 UID 금지 | 공통 |
| | `U-12` 세션 타임아웃 (`TMOUT=600`) | `/etc/profile.d/kisa-tmout.sh` 또는 `/etc/profile` 확인 |
| | `U-13` 패스워드 암호화 (`SHA512`/`yescrypt`) | `/etc/login.defs` `ENCRYPT_METHOD` 확인 |
| **파일·권한** | `U-16`~`U-22` 주요 설정 파일 소유자·권한 | `/etc/passwd(644)`, `/etc/shadow(400/000)`, `/etc/hosts(600)`, `rsyslog.conf(640)`, `/etc/services(644)` |
| | `U-24` 환경변수 파일 권한 | `/etc/profile`, `/etc/bashrc`(Ubuntu `bash.bashrc`), 홈 `.bash*` 타인 쓰기 권한 확인 |
| | `U-27` r-command 파일 제거 | `/etc/hosts.equiv`, `.rhosts` 확인 |
| | `U-30` UMASK 설정 (`022` 또는 `027`) | `/etc/profile`, `/etc/login.defs` 확인 |
| | `U-31` 홈 디렉터리 소유자·권한 | 로그인 가능 계정 홈 디렉터리 소유자 및 `o-rwx`/`g-w` 확인 |
| **서비스·패치** | `U-34`~`U-58` 불필요 서비스 비활성화 | `telnet`, `ftp(vsftpd/proftpd)`, `rsh`, `nfs`, `autofs`, `rpcbind`, `ypserv`, `tftp`, `sendmail/postfix`, `named`, `snmpd` |
| | `U-37` cron 파일 권한 (`640`) | `/etc/cron.allow`, `/etc/cron.deny` 확인 |
| | `U-55` `ftp` 계정 쉘 제한 | `/usr/sbin/nologin` 또는 `/bin/false` 확인 |
| | `U-62` 로그인 경고 배너 | `/etc/motd`, `/etc/issue`, `/etc/issue.net` 확인 |
| | `U-63` `sudoers` 권한 (`440`) | `/etc/sudoers` 권한 및 소유자 확인 |
| | `U-65` 시각 동기화 | `chronyd` (RHEL/SLES) / `systemd-timesyncd` 또는 `chrony` (Ubuntu) |
| | `U-67` 로그 디렉터리 권한 (`/var/log`) | `/var/log` 권한 `755` 이하 확인 |
| **방화벽(선택)** | `U-28` 호스트 방화벽 활성화 여부 | RHEL/SLES15: `firewalld`, Ubuntu: `ufw`, SLES12: `SuSEfirewall2` |

### 3단계: 취약 항목별 순차적 `yes/no` 대화형 조치
1. 진단 완료 후 **취약(`VULN`)으로 판정된 항목만** 번호를 매겨 순차적으로 안내합니다.
2. 각 항목마다 다음 정보를 출력하고 사용자 입력을 받습니다:
   - 항목 코드, 제목, 현재 상태(취약 사유)
   - 적용할 구체적 변경 내용 및 백업 위치
   - 프롬프트: `이 항목을 조치하시겠습니까? [y: 적용 / n: 건너뛰기 / q: 종료]: `
3. 사용자가 `y` 또는 `yes`를 입력한 경우에만:
   - 변경 대상 파일을 백업 디렉터리에 자동 복사
   - OS 계열에 맞는 조치 명령 실행
   - `sshd -t` 등 사전 문법 검증 수행 (실패 시 즉시 백업본으로 자동 복원)
   - 조치 후 해당 항목 재검증 결과를 `[조치 완료 -> 양호]` 또는 `[조치 실패]`로 즉시 표시
4. 모든 항목 순회가 끝나면 **최종 요약표(조치 전 vs 조치 후 양호/취약/건너뜀 건수)**와 **롤백 안내**를 출력합니다.

---

## 3. 안전성 및 코드 품질 기준
- `user_global` 규칙에 따라 **한글 주석**을 상세히 작성하고, 코드 생략 없이 복사·실행 가능한 단일 완성본으로 작성합니다.
- `bash -n` 문법 검사 및 로컬 검증을 거쳐 배포합니다.
