# 개요: AWS_제로데이_서버보안점검
- 개발상태: 🟡진행중
- 시작일: 2026-12-22
- 종료일:
- 배포환경: EC2:전체 (ap-northeast-2), sk-beta-gen2, sk-prod

- [개발목표](#개발목표)
  - [현재 이슈](#현재-이슈)
  - [수정 방향](#수정-방향)
- [수정되는 프로젝트](#수정되는-프로젝트)
- [수정되는 AWS 인프라](#수정되는-aws-인프라)
  - [kube-infra](#kube-infra)
  - [기타 AWS 리소스](#기타-aws-리소스)

## 개발목표
### 현재 이슈
- 제로데이 취약점 대응을 위한 AWS 서버(EC2/EKS 노드) 보안점검 필요
- 점검용 AWS CLI readonly 계정(assumed-role LocalReadOnly, 계정 641525751754) 로컬 등록 완료
- Jira EVP-1785 (상위 EVP-1776 AWS 제로데이 서버 보안 강화): 공용 키 페어(`starkoff-seoul`) 일몰, EICE·SSM 전환

### 수정 방향 
- readonly 권한으로 EC2 인스턴스 현황 파악 후 점검 항목 정의 및 수행
- EVP-1785 가이드 기준 서버별 전환 기록표 작성 (02_spec.md)

## 수정되는 프로젝트
### [신규] devops/2026-12-22_EICE_SSM_keypair_check, kube-infra:devops/eice-ssm-keypair-check
- `check_access.py`: EICE·SSM·비상(admin) 접속 경로, 22번 출발지, 키 페어·시작 템플릿·AMI 를 AWS 설정만으로 판정하는 readonly 점검 스크립트 (전환 기록표 md 생성)
- `check_eice_connect.sh`, `check_ssm_connect.sh`: CloudShell 에서 실제 EICE·SSM 접속 시험 (2단계)
- `eice_lib.sh`, `eice_inventory.sh`, `eice_ssm_agent.sh`, `eice_lock_users.sh`, `eice_remove_key.sh`: EICE 경유 서버 안 일괄 작업 (3단계: 조사, 에이전트 설치, 추가 계정 잠금, starkoff-seoul 공개키 제거)
- `ssm_attach_role.sh`: SSM 공용 역할 `LegacyVmSsmRole` 생성·연결, 기존 역할 정책 추가 (AWS API 만 사용)
- `README.md`, `.gitignore`(결과 폴더), `.gitattributes`(sh·py LF 고정), `doc/ssh-access-check.md`, `CLAUDE.md` 문서 목록 1줄

## 수정되는 AWS 인프라
### kube-infra
(미정)

### 기타 AWS 리소스
(미정)
