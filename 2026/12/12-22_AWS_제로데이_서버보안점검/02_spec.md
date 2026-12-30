# 기능요구사항: AWS_제로데이_서버보안점검

- [EC2 인스턴스 현황 파악](#ec2-인스턴스-현황-파악)
- [SSH 키 일몰 전환 기록표 (EVP-1785)](#ssh-키-일몰-전환-기록표-evp-1785)
- [접속 경로 1단계 자동 점검 스크립트](#접속-경로-1단계-자동-점검-스크립트)
- [접속 경로 2단계 실제 접속 시험 스크립트](#접속-경로-2단계-실제-접속-시험-스크립트)
- [범위 밖 요구사항](#범위-밖-요구사항)

## EC2 인스턴스 현황 파악
### 구현내역
1. AWS CLI readonly 계정으로 전 리전 EC2 인스턴스 조회 (2026-12-22)
   - ap-northeast-2 에만 34대 존재 (running 30, stopped 4), 타 리전 0대
   - running 30대 중 EKS 노드 9대 (sk-prod 6: node-group02 4, prod-egress 2 / sk-beta-gen2 3: large 2, egress 1)
   - 나머지 21대 running 은 Name 태그 있는 단독 EC2 (ds-*, ev-*, admin 등)
   - stopped: ds-bridge, ds-dev, ev-msk-client, ev-ftp

### 검증
1. `aws sts get-caller-identity` → assumed-role/LocalReadOnly 확인 (default 프로파일, 리전 ap-northeast-2)
   - 셸에서 `aws` 미인식 시 (설치 후 PATH 미반영) `C:\Users\Administrator\AppData\Local\Programs\Amazon\AWSCLIV2\aws.exe` 로 실행
2. `aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,InstanceType,State.Name,Tags[?Key==`Name`]|[0].Value]' --output table`

## SSH 키 일몰 전환 기록표 (EVP-1785)
### 구현내역
1. EVP-1785 가이드 1장 현황 파악 [1-1]~[1-3]을 readonly 계정으로 실행해 기록표 초안 작성 (2026-12-22 조회 기준)
   - 추가 조회: 보안 그룹 22번 인바운드, 키 페어, 시작 템플릿, 자체 AMI, AMI 이름 (OS 추정)
2. 표기 기준
   - ✅ 확인됨 / 🔶 시험 필요: AWS 설정상 조건은 충족, 접속 시험 안 함 / ⬜ 미확인: 서버 안을 봐야 알 수 있음 / ❌ 조건 미충족 / 🟢 SSM Online (세션 시험 안 함)
   - OS: SSM 등록 서버는 SSM 보고값, 나머지는 **생성 AMI 이름 기준 추정** (이후 업그레이드 여부 미확인)
   - EICE "🔶 시험 필요 (VPC대역 규칙)": 서버 SG 에 EICE SG 참조 규칙은 없지만 VPC 전체 대역 22번 규칙으로 통과 예상. 가이드 6장에서 VPC 대역 규칙을 지우기 전에 [2-3] EICE SG 참조 규칙 추가 필요
   - 비상, 키 사용처, 키 제거: 서버 안에서 [3-7]~[3-9], [4-2]~[4-4] 실행 필요 (readonly 계정으로는 확인 불가)
   - Windows EICE: 1회용 SSH 키 방식은 불가, EICE RDP(3389) 터널은 가능 (`aws ec2-instance-connect open-tunnel --instance-id <ID> --remote-port 3389`, 관리자 비밀번호 로그인). 가이드 8장 정책은 터널 포트를 22번으로 제한하므로 비관리자 RDP 는 정책 추가 필요

### 주요 발견 사항
1. **키 페어:** 키 페어 서버 23대 전부 `starkoff-seoul` 공용 키 사용
   - `test-ec2-keypair`(2020), `starkoff-eks-seoul`(2022)는 사용 중인 인스턴스 없음 → 삭제 후보 (시작 템플릿·AMI 사용 여부는 아래 참고)
   - 시작 템플릿 `ev-esdev(chargecon-ipv6test)` v1 이 `starkoff-seoul` 지정 (IMDS optional). EKS 시작 템플릿 4개는 키 없음
   - 자체 AMI `OCPP-server`(ami-0def21a2088462a52, 2022-09) 존재 → 기존 키 포함 가능성, 가이드 6-2 정리 대상
2. **22번 외부 노출**
   - `ds-bridge`(stopped, 공인 IP 15.164.73.40 유지): SG `ds-bridge-ssh` 에 **22번 0.0.0.0/0**
   - 공인 IP 출발지: 220.70.21.247, 112.164.241.156, 121.167.230.81, 175.125.153.210, 61.82.175.25 (SG `ev-admin`: ds-web01, ev-vpn01), 220.70.21.247 (SG `ds-admin`: ds-db01/api01/api02), 125.129.25.29 (ev-msk-client)
   - `3.36.135.196/32` 는 ev-vpn01 공인 IP. SG `EV-VPN-SSH` 를 통해 VPN 경유 22번 접속 경로가 대부분 서버에 열려 있음
   - 22번 규칙이 있는 키 페어 서버는 ev-msk-client 를 빼고 모두 VPC 전체 대역(172.31.0.0/16, 172.30.0.0/16) 22번 허용
3. **EICE**
   - VPC-EV, VPC-DS 에만 EICE 존재. VPC-EV-BETA, VPC-EV-VOICE, VPC-EV-MSK 에는 없음
   - EICE 전용 SG 아님: VPC-EV EICE 는 SG `admin`(sg-09194bd192d7d99e3, 인바운드 22번 0.0.0.0/0, 인스턴스 미연결), VPC-DS EICE 는 SG `ds-admin`(sg-0dfa61c9fb38f457a) 사용 — **ds-db01, ds-api01, ds-api02 에도 연결된 SG**. 가이드 기준 전용 SG 로 교체 필요
4. **SSM:** Online 5대(EKS beta 노드 3, ev-alpha-ng, ev-voice-agent)는 모두 키 페어 없는 서버. **키 페어 서버 23대는 SSM 0대**
   - 인스턴스 역할 있음: ev-batch-service(`ev-batch-service-log-upload`), ev-ftp(`prodFtpNodeRole`) → SSM 정책 추가로 연결 가능성
   - sk-prod EKS 노드 6대도 SSM 미등록 (노드 역할에 SSM 정책 없음 추정)
5. **비상 경로:** admin(172.31.39.98) 사설 IP 가 VPC-DS 서버 SG 에 이미 허용 → VPC 피어링 경로 존재 추정. admin 은 t2.small, AL2(EOL), IMDS optional, 역할 없음 → 가이드 3-3 admin 강화 조건 미충족. **[결정 2026-12-23] 비상 경로(admin·`vm-recovery`) 미구축: 전 서버 EICE·SSM 확인 후 admin 폐기, 새 admin·복구 키 미생성.** admin 은 sk-prod EKS API 443, ds-mysql 3306, Zabbix 10050/10051 에도 허용돼 있어 폐기 전 용도 이전 필요
6. **OS 지원 종료:** AL2 12대(2026-06 지원 종료, 이미 경과), Ubuntu 20.04 3대. AMI 삭제로 OS 확인 불가 2대(ev-me-main01, ev-ocpp-main-02)
7. **IMDSv1 허용(optional):** 키 페어 서버 중 ev-ocpp-main-02, ev-batch-service, ev-loki-logsearch, ev-msk-client, ev-ftp 외 18대
8. **구세대 인스턴스(t2, m4):** EC2 직렬 콘솔 불가 → 최후 복구는 루트 디스크 수정만 가능 (가이드 9장)
9. **Windows ev-roamvpn:** 3389 는 ev-vpn01 사설 IP(172.31.45.155)에서만 허용, SSM 미등록. EICE RDP 터널을 쓰려면 SG `ev-rdp` 에 EICE SG 출발 3389 허용 필요
10. **EICE 실제 접속(2026-12-22 CloudShell):** 17대 성공, ds-web01 만 연결 실패
   - ds-web01 은 1단계 설정 판정이 🔶(SG 172.31.0.0/16 허용, NACL 통과)였으므로 서버 안 원인(sshd 포트·ListenAddress, ufw/iptables, sshd 중지) 의심. 로그 확인 필요
   - OS 확인: ev-me-main01, ev-ocpp-main-02 = Amazon Linux 2 (AMI 삭제로 미확인이던 서버)
   - `ec2-instance-connect` 패키지 전원 설치됨 (가장 오래된 버전 ev-nbiot-main01 1.1-9)
11. **SSM 비대화형 세션:** `AWS-StartNonInteractiveCommand` 의 command 는 셸을 거치지 않음 (`WHO=$(id -un)` 이 그대로 출력됨). 첫 버전 `check_ssm_connect.sh` 의 sudo 실패 판정은 스크립트 오류 → 명령별 세션으로 수정
12. **SSM 실제 접속(2026-12-22 CloudShell):** Online 5대(EKS beta 노드 3, ev-alpha-ng, ev-voice-agent) 모두 ssm-user 접속·`sudo -n whoami`=root 성공. 키 페어 서버 23대는 SSM 0대 (running 19대 미등록 확인)
   - 수정판 스크립트(명령별 세션) 동작 확인. EICE 가 예비 경로 없이 유일한 무키 접속 경로인 상태 → 가이드 3-1 역할 연결이 다음 순서

13. **SSM 에이전트 (2026-12-23, `eice_ssm_agent.sh` 시험 모드):** EICE 접속 17대 모두 설치·active → 설치 불필요, 역할(SSM 정책)만 붙이면 등록 가능
   - 버전: 3.3.x 6대, 3.2.1705 2대, 3.1.1732 2대, 3.0.x 3대, **2.3.x 4대**(ds-api01·ds-db01 2.3.714, ev-me-main01 2.3.1319, ev-nbiot-main01 2.3.612). Session Manager 최소 요건(2.3.68)은 모두 충족
   - IMDSv2 필수 서버(ev-ocpp-main-02, ev-batch-service, ev-loki-logsearch)는 3.2 이상
   - 미확인: ds-web01(EICE 실패), 정지 4대, ev-roamvpn(Windows)
14. **SSM 역할 연결 후 실제 접속 (2026-12-23 CloudShell `check_ssm_connect.sh`):** running 키 페어 Linux 16대 모두 ssm-user 접속·`sudo -n whoami`=root 성공 → EICE·SSM 둘 다 확인
   - 대상: admin, ds-api01, ds-api02, ds-db01, ev-backend-server, ev-boot02, ev-catm-boot01, ev-catm-main01, ev-loki-logsearch, ev-me-main01, ev-nbiot-main01, ev-ocpp-main-02, ev-tcp-beta2, ev-vpn01, ev-web01, ev-web-dev
   - 에이전트: 모두 3.3.x (3.3.5828.0 12대, 3.3.4793.0 Ubuntu 3대, 3.3.6133.0 ev-loki-logsearch). 2.3.x 4대 포함 전체를 `eice_ssm_agent.sh -U` 로 업데이트 (사용자 실행, 2026-12-23)
   - ev-batch-service 는 결과표에 없음 → **[결정 2026-12-23] 정지, 종료 예정** (정지 서버 6대에 포함, `-E` 역할 작업 불필요)
   - **ev-roamvpn(Windows): `LegacyVmSsmRole` 연결됐지만 미등록** → Windows 에이전트 설치·서비스 상태, 아웃바운드 443 확인 필요. **[결정 2026-12-23] 처리 방법은 Linux 서버 정리 후 마지막에 다시 논의**
   - sk-prod EKS 노드 6대(prod-egress 2, sk-prod-node-group02 4)는 여전히 미등록. 노드그룹 역할에 SSM 정책 없음, 스크립트가 EKS 노드는 건너뜀
   - 키 페어 없는 서버(EKS beta 노드 3, ev-alpha-ng, ev-voice-agent)는 22일과 같이 성공

### 전환 기록표

- EICE 열: 2026-12-22 CloudShell `check_eice_connect.sh` 실제 접속 결과 반영 (running 키 페어 Linux 18대: 성공 17, 실패 1 ds-web01). 전원 `sudo -n whoami` = root. OS 열도 접속 결과의 실제 OS 로 갱신
- EICE: 정지 서버 4대(ds-bridge, ds-dev, ev-ftp, ev-msk-client)와 Windows(ev-roamvpn)는 시험 대상 아님
- SSM 열: 2026-12-23 `ssm_attach_role.sh` 역할 연결 후 CloudShell `check_ssm_connect.sh` 결과 반영. running 키 페어 Linux 16대 접속·sudo 성공, ev-roamvpn 미등록 (주요 발견 14)
- 상태 열: ds-web01, ev-batch-service 는 2026-12-23 정지 (정지 6대 종료 예정)
- 2026-12-30: 비상 열 제거 (비상 경로 미구축 결정 2026-12-23), 담당 열 제거. starkoff-seoul 키 제거 열: running Linux 16대 제거 완료, ev-roamvpn 은 Windows 라 해당없음, 정지 서버는 종료 예정이라 대상 제외. admin 은 정지됨 (폐기 예정)

| 서버 | 인스턴스 ID | 상태 | VPC | 키 페어 | OS | EICE | SSM | 키 사용처 | starkoff-seoul 키 제거 | 22번 정리 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ds-api01 | i-049aede4765d4928d | running | DS | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-12) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역, 사설IP 1 |
| ds-api02 | i-0de6ebd0200d45738 | running | DS | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역, 사설IP 1 |
| ds-db01 | i-0fda19b05349a8d8d | running | DS | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-12) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역, 사설IP 1 |
| admin | i-02ecf95abdbd41e6d | stopped | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ds-web01 | i-0a70c88482a61c6fa | stopped | EV | starkoff-seoul | Ubuntu 20.04 ⚠️EOL | ❌ 연결 실패 (2단계 시험, 원인 확인 필요) | ❌ 역할 없음 (정지, 종료 예정) | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ❌ 공인IP 6, VPC대역 |
| ev-backend-server | i-0d6d3b5038f1672ec | running | EV | starkoff-seoul | Ubuntu 20.04.3 ⚠️EOL | ✅ 접속 성공 (ubuntu, pkg 1.1.12) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.4793.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-batch-service | i-061673959f3adb729 | stopped | EV | starkoff-seoul | Amazon Linux 2023 | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ❌ 미등록 (역할 있음, 정지·종료 예정) | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ❌ 공인IP 1, VPC대역 |
| ev-boot02 | i-00c32b0a4e8a078ec | running | EV | starkoff-seoul | Ubuntu 20.04.2 ⚠️EOL | ✅ 접속 성공 (ubuntu, pkg 1.1.12) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.4793.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-catm-boot01 | i-0a4590aba4fdafe4e | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-14) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-catm-main01 | i-0fa43b387b0b5efe7 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-14) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-loki-logsearch | i-02af6eb2b8dc99408 | running | EV | starkoff-seoul | Amazon Linux 2023.5 | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.6133.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-me-main01 | i-080d68f89b0bff312 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-12) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-nbiot-main01 | i-0cfe9e7a842150965 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-9) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-ocpp-main-02 | i-0bfd3150d6e9954c4 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-roamvpn | i-0ff19ce8ba71fd5ad | running | EV | starkoff-seoul | Windows | ❌ 3389 미허용 (RDP 터널 가능) | ✅ Online (IMDS 경로 추가, agent 3.3.6133.0, Fleet Manager RDP 성공 2026-12-30) | ⬜ | ✅ 해당없음 (Windows, authorized_keys 없음) | ✅ 22번 규칙 없음 |
| ev-tcp-beta2 | i-04b5186b1261ef179 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-vpn01 | i-0240feb8c0eaea109 | running | EV | starkoff-seoul | Ubuntu 22.04.2 | ✅ 접속 성공 (ubuntu, pkg 1.1.14) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.4793.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 6, VPC대역 |
| ev-web-dev | i-0a927c7010ac14c05 | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-19) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ev-web01 | i-081a65e4d0544420a | running | EV | starkoff-seoul | Amazon Linux 2 ⚠️EOL | ✅ 접속 성공 (ec2-user, pkg 1.1-15) | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | ⬜ | ✅ 제거 (2026-12-23 `eice_remove_key.sh`) | ❌ 공인IP 1, VPC대역 |
| ds-bridge | i-0dd8b3eb782aec860 | stopped | DS | starkoff-seoul | AL2 ⚠️EOL | 🔶 시험 필요 (VPC대역 규칙) | ❌ 역할 없음 | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ❌ 0.0.0.0/0, VPC대역 |
| ds-dev | i-051a997d6925eb667 | stopped | EV | starkoff-seoul | AL2 ⚠️EOL | ❌ 22번 미허용 | ❌ 역할 없음 | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ✅ 22번 규칙 없음 |
| ev-ftp | i-081aa955498bb6234 | stopped | EV | starkoff-seoul | AL2023 | 🔶 시험 필요 (VPC대역 규칙) | ❌ 미등록 (역할 있음) | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ❌ VPC대역 |
| ev-msk-client | i-0c5d4563123645910 | stopped | EV-MSK | starkoff-seoul | AL2023 | ❌ VPC에 EICE 없음 | ❌ 역할 없음 | ⬜ | ✅ 대상 제외 (정지·종료 예정) | ❌ 공인IP 1 |

#### 키 페어 없는 서버 (참고)

| 서버 | 인스턴스 ID | VPC | OS | EICE | SSM | 22번 인바운드 |
| --- | --- | --- | --- | --- | --- | --- |
| (EKS sk-prod/prod-egress) | i-003e122707b2142e6 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-prod/prod-egress) | i-016bcd9d01a468c49 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-prod/sk-prod-node-group02) | i-0b6984de56c9c7ca5 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-prod/sk-prod-node-group02) | i-0d82e180426c27703 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-prod/sk-prod-node-group02) | i-01bbc905a9e250425 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-prod/sk-prod-node-group02) | i-09a0f9382fb9b5d82 | EV | AL2023 | ❌ 22번 미허용 | ❌ 미등록 (역할 있음) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-beta-gen2/beta-gen2-egress) | i-075c5c0536f1f8317 | EV-BETA | AL2023 | ❌ VPC에 EICE 없음 | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5226.0) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-beta-gen2/ev-node-beta-gen2-large) | i-0050164552e9a4c9c | EV-BETA | AL2023 | ❌ VPC에 EICE 없음 | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5226.0) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| (EKS sk-beta-gen2/ev-node-beta-gen2-large) | i-02b8573a67e41c988 | EV-BETA | AL2023 | ❌ VPC에 EICE 없음 | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5226.0) | 클러스터 SG 자기참조(전체 프로토콜)만 |
| ev-alpha-ng | i-0b10b6139d5a2d544 | EV-BETA | AL2023 | ❌ VPC에 EICE 없음 | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | 없음 |
| ev-voice-agent | i-09479771a5c626ce0 | EV-VOICE | AL2023 | ❌ VPC에 EICE 없음 | ✅ 접속 성공 (ssm-user, sudo root, agent 3.3.5828.0) | 없음 |

#### 22번 인바운드 출발지 (키 페어 서버)

| 서버 | 보안 그룹 | 22번 출발지 |
| --- | --- | --- |
| ds-api01 | sg-07fcfac92b0a49711(ds-dashboard-fe), sg-0dfa61c9fb38f457a(ds-admin), sg-02d07e95624f6e6b4(ds-proxy-be), sg-0b01be4b62ae94d28(ds-grafana-be), sg-03d909a8f7f4db17f(ds-grafana-fe) | 172.30.0.0/16, 172.31.39.98/32 (admin 사설IP), 220.70.21.247/32 |
| ds-api02 | sg-07fcfac92b0a49711(ds-dashboard-fe), sg-0dfa61c9fb38f457a(ds-admin), sg-02d07e95624f6e6b4(ds-proxy-be), sg-0b01be4b62ae94d28(ds-grafana-be), sg-03d909a8f7f4db17f(ds-grafana-fe) | 172.30.0.0/16, 172.31.39.98/32 (admin 사설IP), 220.70.21.247/32 |
| ds-db01 | sg-0ae664b77f6ec24c6(ds-webdav), sg-0dfa61c9fb38f457a(ds-admin), sg-03d909a8f7f4db17f(ds-grafana-fe), sg-0a42e83a8bd9d871a(ds-influxdb) | 172.30.0.0/16, 172.31.39.98/32 (admin 사설IP), 220.70.21.247/32 |
| admin | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ds-web01 | sg-094b5200942c304a2(ev-admin), sg-0fbb2b88284b2f525(elb01) | 112.164.241.156/32, 121.167.230.81/32, 172.31.0.0/16, 175.125.153.210/32, 220.70.21.247/32, 3.36.135.196/32 (ev-vpn01 공인IP), 61.82.175.25/32 |
| ev-backend-server | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0de95e0fbc310d8e6(ev-lgcentrex-callbackport), sg-0ce085805492182b9(EV-VPN-SSH), sg-0fbb2b88284b2f525(elb01) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-batch-service | sg-0057e0bcbd629133c(ev-vpn), sg-0cd4757fa2273e24c(dbms), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-boot02 | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0cd4757fa2273e24c(dbms), sg-0f443b468aec33fd1(device-api), sg-0ce085805492182b9(EV-VPN-SSH), sg-0fbb2b88284b2f525(elb01) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-catm-boot01 | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0f443b468aec33fd1(device-api), sg-0ce085805492182b9(EV-VPN-SSH), sg-0fbb2b88284b2f525(elb01) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-catm-main01 | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0f443b468aec33fd1(device-api), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-loki-logsearch | sg-039c200be16c1f1aa(ev-alpha-loki), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-me-main01 | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0667c54e3b7f24882(ev-me-dev), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-nbiot-main01 | sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-0f443b468aec33fd1(device-api), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-ocpp-main-02 | sg-0e6e0295b7bcbebd2(ds-test-websocket), sg-03eda1bb9275c3ac9(ev-zabbix-be), sg-025451570771b59e4(ocpp-test), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-roamvpn | sg-0225f269975c02b83(ev-rdp) | - |
| ev-tcp-beta2 | sg-025451570771b59e4(ocpp-test), sg-0f443b468aec33fd1(device-api), sg-0fc3e4950beb6981d(ev-temp-nginx-s3), sg-0ce085805492182b9(EV-VPN-SSH) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-vpn01 | sg-0057e0bcbd629133c(ev-vpn), sg-094b5200942c304a2(ev-admin) | 112.164.241.156/32, 121.167.230.81/32, 172.31.0.0/16, 175.125.153.210/32, 220.70.21.247/32, 3.36.135.196/32 (ev-vpn01 공인IP), 61.82.175.25/32 |
| ev-web-dev | sg-015e39a406fae20ec(ev-web-tomcat), sg-0f443b468aec33fd1(device-api), sg-0de95e0fbc310d8e6(ev-lgcentrex-callbackport), sg-0ce085805492182b9(EV-VPN-SSH), sg-0fbb2b88284b2f525(elb01) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ev-web01 | sg-015e39a406fae20ec(ev-web-tomcat), sg-0cd642532f7298851(elasticache-ec2-ev-web-cache:i-081a65e4d0544420a), sg-0ce085805492182b9(EV-VPN-SSH), sg-0fbb2b88284b2f525(elb01) | 172.31.0.0/16, 3.36.135.196/32 (ev-vpn01 공인IP) |
| ds-bridge | sg-0a82955ce94ed1870(ds-bridge-ssh) | 0.0.0.0/0, 172.30.0.0/16 |
| ds-dev | sg-099d54aef01211896(influx-fe) | - |
| ev-ftp | sg-04cbd891261c3aad9(ev-ftp) | 172.31.0.0/16 |
| ev-msk-client | sg-0f76738da854a682a(ev-vpn) | 125.129.25.29/32 |

### 검증
1. 기록표 재생성: 아래 readonly 명령으로 JSON 수집 후 대조 (원본 JSON·분석 스크립트는 세션 임시 폴더에만 있었음)
   ```
   aws ec2 describe-instances --output json > instances.json
   aws ec2 describe-instance-connect-endpoints --output json > eice.json
   aws ssm describe-instance-information --output json > ssm.json
   aws ec2 describe-security-groups --output json > sg.json
   aws ec2 describe-key-pairs --output json > keys.json
   aws ec2 describe-launch-templates --output json > lt.json
   aws ec2 describe-images --owners self --output json > images.json
   ```
   - PowerShell `>` 출력은 UTF-8 BOM 포함 → python 에서 `encoding='utf-8-sig'` 로 읽기
2. 서버별 🔶, ⬜ 항목은 가이드 2~5장 절차로 실제 접속 시험·서버 안 확인 후 ✅ 로 갱신

## 접속 경로 1단계 자동 점검 스크립트
### 구현내역
1. kube-infra `devops/2026-12-22_EICE_SSM_keypair_check/check_access.py` (python 표준 라이브러리 + aws CLI, CloudShell 에서도 실행)
   - EICE: VPC EICE 존재, 서버 SG 인바운드(EICE SG 참조 또는 EICE ENI IP 포함 대역, Windows 는 3389), EICE SG 아웃바운드, 양쪽 NACL
   - SSM: PingStatus, 인스턴스 역할 정책의 `ssm:UpdateInstanceInformation`·`ssmmessages:OpenControlChannel` 허용, 아웃바운드 443, DHMC, 파라미터 읽기 노출 경고
   - 비상: admin 서버 → 대상 22번 SG 양방향, VPC 간 라우팅(피어링), NACL. 복구 키 등록은 ⬜
   - 22번 출발지 분류 (전체공개, 공인IP(소유 인스턴스 표시), VPC대역, admin 사설 IP, EICE/admin SG 공용 여부)
   - 계정 단위: 키 페어별 사용 대수, 키 지정 시작 템플릿, 자체 AMI, EICE SG 공용 여부, EICE 없는 VPC
   - 출력: `out/report-<시각>.md|json`, `out/snapshot-<시각>/` (`--from-snapshot` 으로 재판정). `out/` 은 gitignore
2. 첫 실행 결과(2026-12-22)는 위 전환 기록표와 일치. 추가 확인 사항
   - DHMC 꺼짐 (`$None`)
   - VPC-DS 서버 3대 비상 경로는 admin 사설 IP(/32) 규칙 + 피어링으로 망 허용
   - SSM Online 인 EKS beta 노드 3대·ev-voice-agent 역할에 SSM 파라미터 읽기 허용 (가이드 3-1 경고 대상)
3. 한계: IAM Resource·Condition, TGW, 프리픽스 목록, 서버 안 상태(패키지·sshd·에이전트·authorized_keys) 미평가

### 검증
1. `python check_access.py` (readonly default 프로파일) → `out/report-*.md` 생성, 34대 판정
2. 기존 수작업 기록표(위 섹션)와 EICE·SSM·22번 판정 대조

## 접속 경로 2단계 실제 접속 시험 스크립트
### 구현내역
1. 현재 readonly 역할(`LocalReadOnly` = ReadOnlyAccess + DenySecrets)은 `SendSSHPublicKey`, `OpenTunnel`, `StartSession`, `SendCommand` 모두 implicitDeny (simulate-principal-policy 로 확인) → 실제 시험은 접속 권한이 있는 계정으로 CloudShell 에서 실행
2. `check_eice_connect.sh`
   - 대상: 기본은 키 페어가 있는 running Linux, `-a` 전체, 인스턴스 ID 지정 가능
   - 서버마다 1회용 ed25519 키 전송 → `ssh -o ProxyCommand="aws ec2-instance-connect open-tunnel ..."` → `sudo -n whoami`, OS, `ec2-instance-connect` 패키지 버전
   - OS 계정 `ec2-user` → `ubuntu` 순서로 시도 (`-u` 로 변경), `publickey` 거부 시 다음 계정
   - 판정: 접속 성공 / sudo 실패 / 인증 실패 / 연결 실패 / 키 전송 실패 / 터널 권한 없음 / EICE 없음, Windows 는 건너뜀
3. `check_ssm_connect.sh`
   - 대상: 기본은 running 전체, `-k` 키 페어 서버만
   - PingStatus 가 Online 이 아니면 접속 시도 없이 원인 표시 (역할 없음 / 역할 있음 / ConnectionLost 등)
   - Online 이면 `ssm start-session --document-name AWS-StartNonInteractiveCommand` 로 접속 계정, `sudo -n whoami`, OS 확인 (Windows 는 PowerShell `whoami`)
   - 가이드 8장 정책은 `SSM-SessionManagerRunShell` 문서만 허용 → 시험용으로 `AWS-StartNonInteractiveCommand` 문서 허용 필요
4. 공통: 서버 1대씩 순서대로, 결과 `*-result-<시각>/result.md` + 서버별 로그, 서버 설정 변경 없음 (CloudTrail·sshd 로그에 기록)

### 검증
1. `bash -n` 문법 확인만 완료 (2026-12-22). 실제 CloudShell 실행은 사용자가 진행
2. 첫 실행 시 확인: 🔶 서버 1대 지정 실행(`./check_eice_connect.sh <ID>`) → 결과·로그 형식 확인 후 전체 실행
3. Windows SSM 비대화형 세션 동작은 미검증

## 접속 경로 3단계 EICE 일괄 작업 스크립트
### 구현내역
1. 2026-12-23 결정: 비상 경로(admin·`vm-recovery`) 미구축 → 키 제거 조건은 서버마다 EICE·SSM 둘 다 실제 접속 성공
2. `eice_lib.sh` (공용): 대상 선정(키 페어 running Linux 기본, `-a`, ID 지정), 1회용 키 + EICE 터널로 `sudo -n bash -s` 원격 실행, SSM PingStatus·세션 확인, `starkoff-seoul` 공개키 본문·지문 조회(`describe-key-pairs --include-public-key`, `-K` 대체), 서버 백업 폴더 `/root/evp1785-backup/<시각>/` + `rollback.sh`
3. `eice_inventory.sh` (읽기 전용): SSM 에이전트 방식·버전·상태, UID≥1000 계정(로그인 셸·비밀번호 잠금·프로세스·크론·sudoers·마지막 로그인), 모든 계정 `authorized_keys` 줄별 지문·starkoff 여부, sshd 로그의 starkoff 키 로그인 기록(계정·출발 IP·횟수). 결과 `result.md`, `users.tsv`, `keys.tsv`, `lock-plan.tsv`(잠금 후보 전부 주석)
4. `eice_ssm_agent.sh`: 없음 → 설치(Ubuntu snap, AL dnf/yum, 실패 시 리전 S3 공식 패키지), 멈춤 → 켜기, `-U` 업데이트, `-R` 재시작
5. `eice_lock_users.sh -p 계획`: 계획 파일 계정만 잠금(셸 nologin, `usermod -L`, `authorized_keys` 비우기). 삭제 안 함. root·ec2-user·ubuntu·접속 계정·UID<1000 제외
6. `eice_remove_key.sh`: SSM Online + SSM 세션(`id -un`) 성공 + EICE 접속 성공 서버만, 모든 계정 `authorized_keys` 에서 공개키 본문 일치 줄 제거 (옵션·주석 무관, 소유자·권한 유지)
7. 2026-12-23 수정: `ssm-user`(SSM 세션 접속 계정)를 잠금 후보·잠금 대상에서 항상 제외 (`eice_lib.sh` `BASE_USERS`, `eice_lock_users.sh` 원격 스크립트에 전달). `eice_inventory.sh` 의 `lock-plan.tsv` 기본값을 잠금으로 변경 (줄 앞 # 없음, 잠그지 않을 계정만 # 를 붙임)
8. 변경 스크립트는 기본 시험 모드, `-y` 로만 적용. 문서: 폴더 `README.md` 3단계, `doc/ssh-access-check.md`, `.gitignore` 를 `*-result-*/`, `plan.tsv` 로 변경

### 검증
1. `bash -n`: 스크립트 5개 + 생성되는 원격 스크립트 4개 문법 확인 (2026-12-23)
2. Git Bash 에서 가짜 `authorized_keys`(옵션 붙은 줄, 빈 줄, 다른 키 섞임)로 키 판정·지문, 키 로그인 기록 집계, 제거 시험 모드·적용·재실행(키 없음), `rollback.sh` 내용 확인
3. 로컬 결과표 awk(추가 계정, starkoff 위치, 기록, 잠금 계획 줄) 가짜 출력으로 확인
4. 미검증: `usermod` 잠금, 에이전트 설치(`systemctl`·패키지 관리자 필요). Docker 데몬 꺼짐, WSL 계정 변경은 범위 밖이라 생략 → 실제 서버 1대로 시험 모드 → `-y` 순서로 확인

## SSM 역할 연결 스크립트
### 구현내역
1. 2026-12-23 결정: ds-web01 정지. 정지 서버 5대(ds-bridge, ds-dev, ev-ftp, ev-msk-client, ds-web01)는 이슈 없으면 종료 → 역할 연결 대상은 running 키 페어 서버. 이후 ev-batch-service 도 정지·종료 예정 (6대)
2. `ssm_attach_role.sh` (CloudShell, AWS API 만 사용)
   - 공용 역할 `LegacyVmSsmRole`: 가이드 [3-1] 그대로 (신뢰 ec2.amazonaws.com, `AmazonSSMManagedInstanceCore`, 인라인 `deny-ssm-parameters`: GetParameter·GetParameters·GetParametersByPath·GetParameterHistory 거부, 같은 이름 인스턴스 프로파일). 있으면 빠진 정책만 추가
   - 역할 없는 서버: `associate-iam-instance-profile` ([3-2]). 새 프로파일 전파 지연 대비 첫 서버 최대 60초 재시도
   - 역할 있는 서버: 역할 교체 없음. `-E` 일 때만 기존 역할에 두 정책 추가. 결과에 같은 역할을 쓰는 다른 서버 표시 (가이드: 앱의 파라미터 사용 확인)
   - EKS 노드·ASG 서버 건너뜀, 기본 시험 모드, `-y` 적용, 결과 폴더 `rollback.sh`(연결 해제·추가 정책 제거)
3. `eice_ssm_agent.sh -U` (rpm): `dnf/yum update` 후 버전이 그대로면 S3 최신 rpm 으로 재설치, 그래도 같으면 `⚠️ 버전 그대로`
4. 문서: 폴더 `README.md` 3단계 2-1, `doc/ssh-access-check.md`(확인·되돌리기·하면 안 되는 것), `CLAUDE.md` 문서 목록

### 검증
1. `bash -n` 통과, `eice_ssm_agent.sh` 원격 스크립트 생성 후 문법 확인
2. 가짜 aws 명령(고정 응답)으로 `ssm_attach_role.sh` 시험 모드·적용·`-E` 확인: 역할 생성 5단계, 첫 연결 실패 후 재시도 성공, EKS·ASG 건너뜀, 키 페어 없는 서버 조용히 제외, 기존 역할 서버 `-E` 없으면 건너뜀·있으면 두 정책 추가, rollback.sh 내용
3. 2026-12-23 CloudShell 실제 실행: 역할 연결 후 `check_ssm_connect.sh` 로 running 키 페어 Linux 16대 SSM 접속·sudo 성공 확인 (주요 발견 14). ev-roamvpn 은 역할만 연결되고 미등록

## 보안 그룹(SG) 정리
### 구현내역
1. 2026-12-30 조사 (로컬 readonly CLI, MFA 세션): 5개 VPC SG 80개. ENI 연결·다른 SG 규칙 참조·RDS(정지 포함)·ElastiCache·시작 템플릿·Lambda·EKS·MSK 설정 대조
2. 분류
   - A. 어디에도 쓰이지 않음 18개 → 1단계 삭제: `public_to_22`(22 ← 0.0.0.0/0), `ElistiCache`(6379 ← 0.0.0.0/0), `msk-public-access`(전체 ← 0.0.0.0/0), `ev-vpn-internal`, `admin-peer`, `admin-ds-dev`, `ds-proxy`, `ev-dev`, `ev-ocpp-websocket`, `ev-s3-proxy`, `ev-zabbix-fe`, `local-csms-alpha`, `github-webhook`, `dbms-beta`(VPC-EV), `dbms-ng-beta`, `es-sk-beta`(OpenSearch 도메인 없음), ev-web-cache 짝 SG 2개(클러스터 없음, 한쪽은 ev-web01 에서 떼고 삭제). default SG·CloudShell Redis 접속용 SG 는 제외
   - B. 종료 예정 정지 서버에만 연결 4개 → 서버 종료 후 삭제: `ds-bridge-ssh`(22·63122·80 ← 0.0.0.0/0), `ev-ftp`, `influx-fe`(ds-dev), MSK VPC `ev-vpn`(ev-msk-client)
   - C-1. 22·3389: EICE SG `admin` 인바운드 22 ← 0.0.0.0/0 (EICE 는 인바운드 불필요), `EV-VPN-SSH`·`ev-admin`(ev-vpn01 공인 IP 에 집·사무실 IP 7개 22번, EV-WEB-LB 에도 연결)·`ds-admin`(Zabbix 10050/10051 ← 172.0.0.0/8: 공인 대역 포함, DS 서버 공인 IP 있음)·`ev-rdp`, 구 admin 사설 IP 규칙(`eks-cluster-sg-sk-prod` 443, `ds-mysql` 3306)
   - C-2. 공인 IP 서버 0.0.0.0/0 포트: `device-api` 6666(debug)·tcp/17, `ds-webdav` 80/443(ds-db01), `ev-alpha-loki` 20021·21000-21999·30000-39999, 테스트 `ocpp-test`·`ds-test-websocket` 9999, `ev-temp-nginx-s3` 14789, `ev-me-dev` 8780·17779, ALB 우회 직접 노출 `elb01` 80/443/8080·`ev-web-tomcat` 8080·`ds-grafana-fe` 3000·`ds-dashboard-fe` 9000/18898, `ev-lgcentrex-callbackport` 24572(Centrex IP 로 축소 가능)
   - C-3. 공개 RDS(ev-api01·ev-boot01·ev-api-readonly*) 5432: `dbms` 외부 IP 중 EV-VPN-2(이동통신사 대역 추정) 사용 여부, `dbms-google-datastudio` Google 넓은 대역, `google-datastream` 사용 여부
   - C-4. `ev-msk-allowed` 전체 ← 0.0.0.0/0 (MSK 공개 접근 DISABLED 라 실제는 VPC·피어링 범위) → VPC 대역·9092-9098 로 축소. 미연결 EIP 1개(요금)
3. 1단계 삭제 스크립트 (kube-infra `devops/2026-12-22_EICE_SSM_keypair_check/`)
   - `sg_cleanup.sh <목록.tsv>`: 기본 시험 모드(확인·백업만), `-y` 적용. 지우기 직전 재확인(이름 일치, default 거부, ENI 없음, 목록 밖 참조 없음, 정지 RDS·ElastiCache·시작 템플릿 `$Latest`/`$Default`·Lambda·EKS 설정 없음), `detach-delete` 는 서버 ENI 에서 떼기(다른 SG 남을 때만), 목록 안 SG 끼리 참조 규칙 해제 후 삭제(3회 재시도)
   - 결과 `sg-result-<시각>/`: `result.md`, `backup/<SG>.json`, `rollback.sh`(같은 이름·설명·규칙·태그로 재생성 — SG ID 는 바뀜 `idmap.txt`, 떼어낸 ENI 에 다시 연결, `ONLY=` 로 하나만)
   - `sg-cleanup-step1.tsv`: A 18개
4. SG 생성·변경 관리 방안 (2026-12-30 현황: Organizations 없음, Security Hub·Config 꺼짐, CloudTrail 관리 이벤트 추적 켜짐, AdministratorAccess 사용자 3명 + 그룹 1명). IAM 에는 CIDR 조건 키가 없어 권한만으로 0.0.0.0/0 을 막을 수 없음 → ① EventBridge(CloudTrail SG 변경 이벤트) + SNS 알림 ② AWS Config 규칙(`restricted-ssh`, `restricted-common-ports`, `vpc-sg-open-only-to-authorized-ports`, `ec2-security-group-attached-to-eni-periodic`) ③ 22·3389 공개 규칙 자동 제거(`AWS-DisablePublicAccessForSecurityGroup`) ④ SG 변경 권한을 MFA 관리자 2~3명으로 한정 ⑤ 태그·0.0.0.0/0 은 LB SG 에만 등 운영 규칙. Firewall Manager 는 Organizations 필요로 제외
   | 순서 | 방법 | 효과 |
   | --- | --- | --- |
   | 1 | EventBridge + SNS 알림: CloudTrail 의 SG 생성·규칙 추가 이벤트를 메일·Slack 으로 | 몇 분 안에 누가 어떤 대역을 열었는지 앎. 비용 거의 없음, 바로 적용 가능 |
   | 2 | AWS Config 규칙: `restricted-ssh`, `restricted-common-ports`, `vpc-sg-open-only-to-authorized-ports`, 미사용 SG 탐지 | 규칙 위반 SG 목록·변경 이력이 남음 (aws-diff 대체와 함께) |
   | 3 | 자동 조치: 위반 시 `AWS-DisablePublicAccessForSecurityGroup` 실행 | 22·3389 를 인터넷 전체에 연 규칙을 자동 제거. 다른 포트는 ALB 처럼 정상인 경우가 있어 알림만 |
   | 4 | IAM 권한 축소: SG 생성·변경 권한을 MFA 관리자 2~3명으로 한정 | 실수할 수 있는 사람 수 자체를 줄임 (관리자 MFA 과제와 함께) |
   | 5 | 운영 규칙: 태그(`Owner`, `Purpose`) 필수, 0.0.0.0/0 은 로드 밸런서 SG 에만 | 사람이 지킬 규칙 |

5. 문서: kube-infra `doc/security-group.md`(신규, `CLAUDE.md` 문서 목록), 폴더 `README.md`

### 검증
1. `bash -n` 통과. 로컬에 jq 가 없어 시험 실행 못 함 → CloudShell 시험 모드 결과로 확인 예정
2. 분류 근거: readonly CLI 로 SG·ENI·RDS·ElastiCache·Lambda·시작 템플릿·MSK·ELB·EIP 조회 (2026-12-30)

## AWS Config·Security Hub 권장 설정
### 구현내역
1. 현황 (2026-12-30 readonly 조회): Organizations 없음(단일 계정 641525751754), 리소스 대부분 ap-northeast-2, AWS Config 기록기 없음, Security Hub CSPM 미구독, GuardDuty 미확인, CloudTrail 관리 이벤트 추적 `management-events`(멀티 리전, S3) 켜짐
2. **2026-12-30 적용 완료 (사용자, 아래 권장안대로):**
   - AWS Config: 서울, 모든 리소스 유형 + 연속 기록, 전용 S3 버킷, SNS 스트리밍 끔, 규칙 `restricted-ssh` 1개
   - Security Hub: Essentials, 서울만, 홈 리전 없음, Network reachability scanning 켬, Inspector(EC2·ECR 등), Threat detection 미선택(GuardDuty 는 2026-12-22 부터 GuardDuty 직접 과금으로 켜져 있음)
   - 남은 확인: Config 유형별 재정의(ENI·Volume 일 1회, ResourceCompliance 제외)·보존 730일·S3 수명 주기, Security Hub CSPM FSBP 활성·CIS 1.2 끄기, 첫 결과(수 시간~하루) 확인, 30일 뒤 비용
3. 권장 순서: ① Config 기록 켜기 → ② Config 규칙 → ③ 22·3389 자동 조치 → ④ Security Hub(FSBP) → ⑤ 알림 → ⑥ 30일 뒤 비용·노이즈 보고 조정. 모두 쓰기 권한 계정 작업 (readonly 범위 밖)

#### AWS Config 기록 설정 (aws-diff 대체)

| 항목 | 권장값 | 이유 |
| --- | --- | --- |
| 리전 | ap-northeast-2 만 | 리소스가 서울에 있음. 다른 리전은 리소스 생기면 추가 |
| 전역 리소스(IAM) | ap-northeast-2 에서만 기록 | 여러 리전에서 켜면 IAM 이 중복 기록·과금 |
| 기록 범위 | **모든 리소스 유형(All resource types) + 유형별 재정의** (2026-12-30 수정) | 과금은 유형 수가 아니라 기록된 변경(구성 항목) 수 기준 — 리소스가 없는 유형은 비용 0. 새 종류 리소스도 빠짐없이 기록되고 Security Hub 제어가 "데이터 없음"이 되지 않음 |
| 기본 빈도 | 연속(Continuous) | SG·IAM·라우팅·피어링·공개 여부 변경을 바로 기록 |
| 일 1회(Daily) 재정의 | `AWS::EC2::NetworkInterface`, `AWS::EC2::Volume` | EKS 파드 IP·노드 교체로 가장 자주 바뀜. 빼지 않고 하루 1번만 기록해 SG 연결 이력은 남김 |
| 제외 재정의 | `AWS::Config::ResourceCompliance` | 규칙 평가 결과 변화를 구성 항목으로 기록해 비용을 키움. 준수 현황은 규칙 화면·Security Hub 에서 그대로 보임 (준수 이력 타임라인만 없음) |
| 저장 | 전용 S3 버킷(퍼블릭 차단, 버전 관리), 접두사 불필요 | 기존 CloudTrail 버킷과 같이 쓸 때만 접두사로 구분 |
| 보존 | Config 데이터 보존 기간 2년(`put-retention-configuration --retention-period-in-days 730`, 콘솔 설정 > 데이터 보존 기간) + S3 수명 주기 규칙(730일 후 삭제 또는 Glacier) | 설정 화면에 없음: Config 내부 이력과 S3 파일 보존은 각각 따로 설정 |
| 알림 | SNS 스트리밍 끔. 규칙 위반만 EventBridge → SNS (아래 ⑤) | SNS 스트리밍은 모든 구성 변경·스냅샷 전달마다 알림이 가서 너무 많음 |

#### AWS Config 규칙 (관리형)

| 규칙 | 파라미터·대상 | 현재 걸릴 것 |
| --- | --- | --- |
| `restricted-ssh` | 22 ← 0.0.0.0/0 | EICE SG `admin`, `ds-bridge-ssh`, `public_to_22` (SG 1·2단계 후 0) |
| `restricted-common-ports` | blockedPort: 20, 21, 3389, 3306, 5432, 6379, 6666, 8086, 9200 | `ElistiCache`, `device-api` 6666, `influx-fe` 8086 등 |
| `vpc-sg-open-only-to-authorized-ports` | authorizedTcpPorts: 80, 443 + 충전기 장비 포트(7779, 8779 등 실제 필요분), UDP 는 OpenVPN 1194·음성 RTP | 테스트 포트·ALB 우회 포트. 예외 목록이 곧 "인터넷 공개 허용 포트 목록" 문서가 됨 |
| `ec2-security-group-attached-to-eni-periodic` | 일 1회 | 쓰지 않는 SG (1단계 후 재발 감시) |
| `vpc-default-security-group-closed` | - | VPC-EV·DS default SG 는 RDS·ALB·MSK 가 사용 중 → 바로 고치지 말고 위반으로만 관리 |
| `rds-instance-public-access-check` | - | ev-api01, ev-boot01, ev-api-readonly, ev-api-readonly-google |
| `eks-endpoint-no-public-access` | - | sk-prod, sk-beta-gen2 (공개 endpoint 축소 과제) |
| `ec2-imdsv2-check` | - | IMDSv2 미강제 서버 (IMDSv2 과제) |
| `ec2-instance-managed-by-systems-manager` | - | SSM 미등록 서버 (EKS sk-prod 노드 등) |
| `iam-user-mfa-enabled`, `root-account-mfa-enabled`, `iam-root-access-key-check`, `access-keys-rotated`(90일) | - | 관리자 MFA 과제 확인용 |
| `cloudtrail-enabled`, `s3-account-level-public-access-blocks-periodic`, `eip-attached` | - | 미연결 EIP 1개 |

- **2026-12-30 결정 방향: Security Hub 를 켜므로 Config 설정 2단계(Rules)에서는 `restricted-ssh` 하나만 선택.** Security Hub FSBP 가 같은 내용을 자체 Config 규칙(`securityhub-*`)으로 평가하므로 위 표를 Config 에도 직접 만들면 평가가 두 번 돌고(과금·중복 결과) 관리할 곳이 둘이 됨. 대응: `restricted-common-ports`→EC2.19(22·3389·3306·5432 등 고위험 포트), `vpc-sg-open-only-to-authorized-ports`→EC2.18(허가 포트 파라미터 Security Hub 에서 지정), 미사용 SG→EC2.22, default SG→EC2.2, 공개 RDS→RDS.2, EKS 공개 endpoint→EKS.1, IMDSv2→EC2.8, SSM 관리→SSM.1, MFA→IAM.6·IAM.19, CloudTrail→CloudTrail.1, S3 공개 차단→S3.1, 미연결 EIP→EC2.12. `restricted-ssh` 만 직접 두는 이유는 자동 조치 연결 때문 (Security Hub 가 만든 서비스 연결 규칙에는 자동 조치를 붙일 수 없음). Security Hub 를 켜지 않기로 하면 위 표 전체를 Config 규칙으로 추가
- 자동 조치는 `restricted-ssh` 에만 연결: SSM Automation `AWS-DisablePublicAccessForSecurityGroup` (22·3389 의 0.0.0.0/0·::/0 규칙 제거, Automation 용 IAM 역할 필요). SG 2단계(EICE SG `admin` 22 ← 0.0.0.0/0 제거) 끝난 뒤 자동으로 켬. 다른 규칙은 ALB·장비 포트 등 정상 공개가 섞여 있어 알림 후 사람이 판단
- 적합성 팩(Operational Best Practices 등)은 규칙 수가 많아 평가 비용·노이즈가 큼 → Security Hub 로 대신

#### Security Hub CSPM

| 항목 | 권장값 | 이유 |
| --- | --- | --- |
| 요금제(Capabilities plan) | Essentials (기본). Threat Analytics(GuardDuty 기반 위협 탐지) 추가는 무료 체험 기간에 켜서 비용·결과 보고 결정 | Essentials 가 추가 기능의 전제. 제로데이 점검 취지상 침해 징후 탐지(GuardDuty)도 가치가 큼 |
| 리전 | ap-northeast-2 만 (All regions 아님) | Config 를 서울에만 켰으므로 다른 리전은 평가할 데이터 없이 비용만 듦. 안 쓰는 리전에 몰래 만든 리소스(채굴 등) 감시는 별도 과제 (GuardDuty 전 리전 또는 리전 비활성화) |
| 홈 리전(리전 간 집계) | 켜지 않음 (2026-12-30 수정) | 콘솔에서 홈 리전을 켜면 연결 리전을 반드시 하나 이상 골라야 함 → 서울만 쓰므로 불필요. 다른 리전을 켜게 되면 그때 서울을 홈 리전으로 만들면 됨 (나중에 만들어도 됨, 집계 무료) |
| Network Scanning (네트워크 도달성 스캔) | 켬 | Essentials 포함·추가 비용 없음(2026-07 출시). 인터넷에서 실제로 포트에 접속해 보고(약 12시간마다) "설정상 열림"이 아니라 "실제로 닿음"을 확인 → SG 3단계(0.0.0.0/0 포트 정리) 근거. 실제 접속 시도라 앱 로그(장비 포트 7779 등)에 짧은 연결 기록이 남을 수 있음 |
| 표준 | AWS Foundational Security Best Practices(FSBP) v1.0.0 만 | 계정 전반 기본 점검. CIS·NIST·PCI 는 요구가 생기면 추가 |
| 통합 제어 결과 | 켬 (기본) | 표준이 여러 개여도 결과 1건 |
| 먼저 볼 제어 | EC2.2(default SG), EC2.18(허가 포트만 공개), EC2.19(고위험 포트 무제한), EC2.21(NACL 22·3389), EC2.22(미사용 SG), EC2.8(IMDSv2), EC2.9(공인 IP), SSM.1(SSM 관리), RDS.2(공개 RDS), EKS.1(공개 endpoint), IAM.6·IAM.19(MFA), CloudTrail.1, S3.1·S3.8 | 이번 점검 과제와 1:1 대응 |
| 끌 제어 | 사용하지 않는 서비스 제어, 의도된 공개(ALB 80/443 등)는 제어를 끄지 말고 결과를 "억제(Suppressed)" + 사유 | 노이즈를 줄이되 예외 근거를 남김 |
| Config 기록 범위 | 위 기록 유형으로 시작 → 결과가 "데이터 없음"인 제어가 있으면 해당 유형 추가 | 지정 유형만 기록하면 일부 제어는 평가 불가 |
| 비용 확인 | 30일 무료 체험 동안 Security Hub·Config "사용량"에서 월 예상 비용 확인 후 유지 결정 | 검사 횟수·기록 항목 수 과금 |

#### Security Hub 켜기 마법사 단계별 권장 (2026-12-30)
- 사전 조회: running EC2 27대, ECR 리포지토리 49개(현재 기본 스캔), Lambda 0, IAM 역할 56·사용자 12, Inspector 꺼짐, **GuardDuty 는 2026-12-22 부터 켜져 있음**(GuardDuty 자체 과금, 6시간 주기)
- 1단계 기능 선택: Essentials plan (Posture management·Vulnerability management 포함·고정). Threat detection 은 이미 켠 GuardDuty 를 Security Hub 과금(threat analytics)으로 옮기는 선택 → 기존 GuardDuty 무료 체험(2026-12-22~약 2027-01-21) 끝날 때 비용 보고 결정. 리전: 특정 리전(서울)
- 2단계: 홈 리전 없음
- 3단계 Customize Essentials plan: Network reachability scanning 켬 (위 표)
- 4단계 Configure vulnerability management (Amazon Inspector, Essentials 가격에 포함):
  - EC2 스캔 켬, 스캔 방식 하이브리드(SSM 등록 서버는 에이전트 방식, 나머지(sk-prod 노드 등)는 에이전트 없는 EBS 스냅샷 방식)
  - ECR 향상된 스캔 켬, 재스캔 기간은 짧게(push 30일 등) — 이미지 1개 = 1/18 단위 과금이라 오래된 이미지까지 평생 스캔하지 않음. 필요하면 사용 중 리포지토리만 포함 필터
  - Lambda 표준 스캔: 함수 0개라 켜도 비용 없음. Lambda 코드 스캔·AMI 스캔은 별도 과금 추가 기능 → 끔
- 5단계 Configure threat detection (1단계에서 선택했을 때만): 현재 GuardDuty 설정 유지 — 기본(CloudTrail·VPC 흐름·DNS), S3 데이터 이벤트, EKS 감사 로그, EBS 악성코드 검사, RDS 로그인, Lambda 네트워크 켬 / 런타임 모니터링(EKS·EC2 에이전트 필요, vCPU 과금)·AI Protection 끔
- 6단계 검토: 리전 서울만, 홈 리전 없음, Essentials·Network scanning 확인 후 활성화. 켠 뒤 Security Hub CSPM > 보안 표준에서 FSBP 활성 확인. 같이 켜지는 CIS 1.2.0(구버전)은 결과 중복이라 끄기 권장 (Essentials 는 리소스 단위 과금이라 검사 수와 비용은 무관)
- 비용: Essentials 는 리소스 단위 과금(EC2 1, ECR 이미지 1/18, IAM 역할·사용자 1/125), 30일 무료 체험(계정·리전별) → 사용량 화면에서 월 예상 비용 확인
- GuardDuty 는 사용자가 2026-12-22 켬. Security Hub Threat detection(threat analytics) 과 비교 (2026-12-30):
  - 탐지 엔진은 같은 GuardDuty. 차이는 과금 경로 — threat analytics 는 Essentials 가 있어야 하고 CloudTrail·로그 분석 비용을 Security Hub 로 청구, 거기 포함되지 않는 GuardDuty 기능(악성코드 검사·RDS 등)은 계속 GuardDuty 청구. threat analytics 는 Essentials 30일 무료 체험 대상 아님
  - 현재 GuardDuty 예상 비용 (`get-usage-statistics`, 켠 뒤 약 8일): CloudTrail $18.46, VPC 흐름 $13.96, EKS 감사 로그 $12.15, RDS 로그인 $6.79, DNS $0.92, S3 $0.10 = 약 $52 → **월 약 $200 추정**. 무료 체험 남은 기간 23일(2027-01-22 경 종료)
  - 결정 방법: 무료 체험 끝나기 전 GuardDuty 콘솔 사용량(월 예상)과 같은 사용량(CloudTrail 이벤트 수, 로그 GB)을 Security Hub 요금(threat analytics)으로 계산해 비교. 공개 단가는 블로그마다 달라 공식 요금 페이지·AWS 요금 계산기로 확인
  - 비용 줄이기 후보: EKS 감사 로그(월 약 $45, EKS 침해 탐지 핵심이라 유지 권장), RDS 로그인(월 약 $25, 공개 RDS 4대가 있어 유지 권장). CloudTrail·VPC 흐름·DNS 는 기본 기능이라 끌 수 없음
- GuardDuty 현재 탐지 8건 (2026-12-30, 모두 Low `Recon:EC2/PortProbeUnprotectedPort` — 인터넷 전체에 연 포트를 외부가 두드림): ev-ocpp-main-02 9999(Cryptomining-Related 로 분류) 420회, ev-nbiot-main01 8779 206회, ds-db01 3000 149회, ev-voice-agent 7881 13회, ev-backend-server 24572 7회, ds-api01 18898 5회, ev-catm-boot01 8779 3회, ev-me-main01 8780 1회 → SG 3단계 근거 (9999·3000 은 테스트·Grafana 직접 노출)

#### 알림 (⑤)
- EventBridge 규칙 2개 → SNS(메일·Slack):
  1. Security Hub 결과 `Severity.Label` CRITICAL·HIGH, `Workflow.Status` NEW
  2. CloudTrail SG 변경 이벤트(`CreateSecurityGroup`, `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules`) — Config 평가 전에 즉시 앎 (SG 관리 방안 1번)
- GuardDuty(위협 탐지: 비정상 로그인·암호화폐 채굴·악성 IP 통신)는 Security Hub 에 결과가 모이므로 함께 켜기 검토 (30일 무료 체험)

### 검증
1. 현황은 readonly CLI 로 확인 (2026-12-30): `configservice describe-configuration-recorder-status` 결과 없음, `securityhub describe-hub` 미구독, `organizations describe-organization` 미가입, `cloudtrail describe-trails`
2. 규칙·제어 이름은 AWS 관리형 규칙·FSBP 제어 목록 기준. 켠 뒤 Config 규칙 "준수/미준수" 수와 Security Hub 보안 점수로 확인 예정

## 범위 밖 요구사항
1. readonly 계정이므로 리소스 변경 작업은 범위 밖
