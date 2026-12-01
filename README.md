# kisa_linux_hardening2026

KISA 주요정보통신기반시설 기술적 취약점 분석·평가 기준을 기반으로, 다양한 Linux 배포판에서 **취약점 진단**과 **항목별 순차적 대화형(`yes/no`) 보안 조치**를 수행하는 통합 쉘 스크립트 저장소입니다.

## 지원 운영체제 (9종)
- **RHEL 계열**: Rocky Linux 8 / 9, RHEL 8 / 9, CentOS 7 / 8
- **Ubuntu 계열**: Ubuntu 22.04 LTS
- **SUSE 계열**: SUSE Linux Enterprise Server (SLES) 12 / 15

## 파일 구성
- [`kisa_linux_hardening.sh`](./kisa_linux_hardening.sh): 멀티 OS 통합 보안 진단 및 `yes/no` 대화형 조치 스크립트 (`+x` 실행 권한 포함)
- [`docs/linux_hardening_script_plan.md`](./docs/linux_hardening_script_plan.md): 스크립트 설계 및 구현 계획서

## Linux 서버에서 바로 클론 및 실행하기

```bash
# 0. (git 미설치 시 OS에 맞게 설치)
#   Rocky/RHEL/CentOS: sudo dnf install -y git   (CentOS 7: sudo yum install -y git)
#   Ubuntu:            sudo apt-get update && sudo apt-get install -y git
#   SUSE SLES:         sudo zypper install -y git

# 1. 저장소 클론 및 디렉터리 이동
git clone https://github.com/bluemoon-park/kisa_linux_hardening2026.git
cd kisa_linux_hardening2026

# 2. 전체 진단 후 취약 항목별 순차적 yes/no 조치 적용
sudo ./kisa_linux_hardening.sh

# 3. (선택) 조치 없이 양호/취약 진단 리포트만 확인
sudo ./kisa_linux_hardening.sh --check-only
```

## 주요 안전장치
- 설정 변경 전 원본 파일을 `/var/backups/kisa_hardening_<타임스탬프>/`에 자동 백업합니다.
- 전체 실행 내역은 `/var/log/kisa_hardening_<타임스탬프>.log`에 저장됩니다.
- `U-01`(SSH) 조치 시 `sshd -t` 문법 검증 실패 시 즉시 원본으로 자동 복원합니다.
- `U-28`(방화벽) 조치 시 SSH(`22/tcp`)를 먼저 허용한 후 방화벽을 활성화하여 원격 접속 단절을 방지합니다.
