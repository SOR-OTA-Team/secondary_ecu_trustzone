# 서버–Primary–Secondary OTA: 프로세스 / 키 / 통신 보안 정리

> 범위: OTA 서버 → Primary ECU → Secondary ECU(STM32)까지의 E2E 업데이트 과정에서
> (1) 어떤 값을 교환하는지, (2) Secure World(TEE)에서 키를 어떻게 생성/사용하는지,
> (3) Primary가 Secondary에 무엇을 물어 통신을 성립시키는지,
> (4) Secondary 스펙에서 TEE/암호/패킷 무결성이 실현 가능한지를 정리한다.
>
> 근거 코드: `aktualizr-tee/ta/aktualizr_ta.h`
> — command `CMD_PROVISION_KEY(0x01)`, `CMD_GET_PUBLIC_KEY(0x02)`, `CMD_SIGN_ECU_MANIFEST(0x03)`, `CMD_TLS_KEY_OP(0x04)`
> — object id `aktualizr_ecu_key`(ECDSA P-256), `aktualizr_tls_key`(ECDH P-256), `aktualizr_ecu_serial`

---

## 1. 한 줄 요약

OTA 서버는 Uptane metadata로 펌웨어 무결성을 보장하고, Primary ECU는 이를 검증한 뒤 **UDS 진단 플래싱**으로 Secondary(STM32)에 전달한다. **키 생성·서명·UDS 인증 비밀은 Primary의 TrustZone(Secure World) 안**에서만 처리되어, Normal World(Linux)가 탈취돼도 임의 펌웨어 설치를 막는다. 전송 구간 자체의 기밀성/재전송 방어는 현재 끝점 검증에 의존하며, 강화 시 **SecOC**로 보완한다.

---

## 1.1 AUTOSAR Classic에서 참고한 부분

본 설계는 AUTOSAR Classic 전체 스택을 포팅하는 것이 아니라, **Secondary ECU를 Classic ECU로 보고 진단 플래싱 방식과 모듈 책임 분리를 참고**한다.

| 참고 대상 | Classic 표준 | 본 설계에 반영 |
|---|---|---|
| 진단 플래싱 절차 | **UDS (ISO 14229)** — `0x10/0x27/0x22/0x31/0x34/0x36/0x37/0x11` | Primary가 tester, Secondary가 UDS server로 동작 (§3.5~3.7) |
| CAN 전송 | **CanTp (ISO 15765-2)** | 큰 펌웨어를 ISO-TP로 분할/재조립 전송 |
| 진단 처리 모듈 | **DCM** (Diagnostic Communication Manager) | session/security/download/transfer 처리 역할을 Secondary에서 단순 구현 |
| 통신 스택 경로 | CAN Driver→CanIf→CanTp→PduR→DCM | 수신 경로 구조 참고 |
| 플래시 처리 | **Bootloader + Fls(Flash Driver)** | inactive slot write / verify / activate |
| 영속 메타데이터 | **NvM/Fee** | boot flag·version·rollback counter 저장 |
| 전송 메시지 인증 | **SecOC** (AES-CMAC + freshness) | 패킷 보안 강화안으로 참고 (§5.2) |

> 즉, **wire-level 프로토콜(UDS/ISO-TP)과 모듈 책임 분리는 Classic을 따르되**, 풀 BSW와 SecOC·CSM은 PoC 범위에서 단순화/제외한다. 자세한 매핑은 §6 및 `secondary_ecu_tee_autosar_design.md` 참고.

---

## 2. 구현 내용 / 구현 계획

### 2.1 현재 구현된 것 (`aktualizr-tee`)

| 항목 | 내용 | 위치 |
|---|---|---|
| ECU 키 생성/저장 | ECDSA P-256, Secure Storage `aktualizr_ecu_key` | `CMD_PROVISION_KEY` |
| TLS 키 생성/저장 | ECDH P-256, `aktualizr_tls_key` | `CMD_PROVISION_KEY` |
| 공개키 추출 | `0x04‖x‖y` (65B) | `CMD_GET_PUBLIC_KEY` |
| Manifest 서명 | serial 일치 확인 후 SHA-256 → ECDSA(64B `r‖s`) | `CMD_SIGN_ECU_MANIFEST` |
| TLS private op | ECDH shared secret 도출 | `CMD_TLS_KEY_OP` |
| TA unit test | 위 4개 command 검증 | `tests/ta_unit_test.c` |

### 2.2 구현 계획 (미구현 / 설계 단계)

| 우선순위 | 항목 | 비고 |
|---|---|---|
| Step 1 | STM32 최소 UDS 플래싱 (CAN→ISO-TP→UDS→flash write) | Secondary 펌웨어 |
| Step 2 | Primary SocketCAN UDS client (inventory/transfer/retry) | Flashing Adapter |
| Step 3 | aktualizr install hook ↔ UDS adapter 연결 | E2E 연결 |
| Step 4 | TEE 확장 command (UDS unlock secret, rollback counter) | 아래 `*` API |
| Step 5 | 패킷 보안(SecOC) + 복구/공격 시나리오 검증 | 강화 |

> 본 문서에서 `*` 표시 함수(`DeriveUdsSecurityKey`, `CheckRollback`, `CommitInstalledVersion` 등)는
> 설계만 된 **미구현 확장 TEE API**이다. 표시 없는 것은 현재 구현(`aktualizr-tee`)이다.

---

## 3. E2E 프로세스 (도식)

### 3.1 전체 그림

```
┌──────────┐   ① provisioning: 공개키/serial/CSR  ↔  인증서
│   OTA    │◄──────────────────────────────────────────────┐
│  Server  │   ② mTLS handshake                            │
│(Director)│   ③ Uptane metadata + firmware(hash/version)  │
│          │──────────────────────────────────────────────►│
└──────────┘   ⑥ signed vehicle manifest                   │
       ▲                                                    ▼
       │                                          ┌───────────────────┐
       │                                          │   Primary ECU     │
       │                                          │  (Linux / Cortex-A)│
       └──────────────────────────────────────────│  ┌──────────────┐ │
                                                   │  │  TrustZone   │ │ ← 키·UDS secret·
                                                   │  │ Secure World │ │   rollback counter
                                                   │  └──────────────┘ │
                                                   └─────────┬─────────┘
                                            CAN / ISO-TP / UDS │
                                  ④ 조회(0x22) ⑤ 인증(0x27) 전송(0x34/36/37)
                                                             ▼
                                                   ┌───────────────────┐
                                                   │ Secondary (STM32) │
                                                   │ DCM/Bootloader    │
                                                   │ 이미지 재검증     │
                                                   └───────────────────┘
```

### 3.2 Phase 0 — Provisioning & Secure World 키 생성

```
Normal World (aktualizr)        Secure World (OP-TEE TA)
        │  CMD_PROVISION_KEY(ECU) │
        │────────────────────────►│  TEE_GenerateKey(ECDSA P-256)
        │                         │  → Secure Storage: aktualizr_ecu_key
        │  CMD_PROVISION_KEY(TLS) │
        │────────────────────────►│  TEE_GenerateKey(ECDH P-256)
        │                         │  → aktualizr_tls_key
        │  CMD_GET_PUBLIC_KEY     │
        │◄────────────────────────│  0x04 ‖ x ‖ y  (65B, 공개키만 반출)
```

- **개인키는 절대 TEE 밖으로 나오지 않는다.** 밖으로 나가는 건 공개키(65B)뿐.
- 서버 등록: Primary 공개키 → Director DB `ecus.public_key`. Secondary의 serial/hw id/공개키/버전도 등록.

**교환 값**

| 방향 | 값 |
|---|---|
| Primary → 서버 | ECU 공개키, ECU serial, VIN/device id, (TLS 공개키 기반) CSR |
| 서버 → Primary | client 인증서(X.509), CA 인증서 |

### 3.3 Phase 1 — 서버 ↔ Primary mTLS

| 단계 | 교환 값 | 키 사용 |
|---|---|---|
| TLS handshake | client 인증서 ↔ server 인증서 | ECDH private op = `CMD_TLS_KEY_OP` (Secure World) |
| 상호 인증 | 양쪽 인증서 검증 | TLS 스택은 NW OpenSSL, private op만 TA |

### 3.4 Phase 2 — 서버 → Primary (metadata + 펌웨어)

```
Director ──► Root → Timestamp → Snapshot → Targets (서명된 metadata)
Image Repo ──► firmware binary

Primary 검증 (이 구간에서 끝):
  1) metadata 4종 서명 검증
  2) target hardware id / ECU serial 매칭
  3) firmware hash/length 일치
  4) version 후퇴 아님 (anti-rollback)  ← CheckRollback()*
```

| 교환 값 | 설명 |
|---|---|
| Root/Timestamp/Snapshot/Targets | TUF/Uptane 서명 metadata |
| target descriptor | ECU serial, hw id, filename, **hash, length, version** |
| firmware binary | 실제 이미지 |

> **검증을 통과한 펌웨어만 Secondary로 내려간다.**

### 3.5 Phase 3 — Primary → Secondary: 통신 성립 (UDS 시퀀스)

```
Primary (UDS client)                 Secondary (DCM/Bootloader)
     │  0x22 ReadDataByIdentifier         │
     │───────────────────────────────────►│  serial / hw id / app version /
     │◄───────────────────────────────────│  active slot / last result  반환
     │                                     │
     │  0x10 DiagnosticSessionControl      │  programming session 진입
     │───────────────────────────────────►│
     │  0x27 SecurityAccess (request seed) │
     │───────────────────────────────────►│
     │◄───────────────────────────────────│  seed (random)
     │   key = DeriveUdsSecurityKey(seed)* │  ← Secure World에서 계산
     │  0x27 SecurityAccess (send key)     │
     │───────────────────────────────────►│  key 일치 → 잠금 해제
```

**Secondary에 요청해 받는 정보(`0x22`)와 그 용도**

| 받는 값(DID) | 왜 필요 |
|---|---|
| ECU serial | target 대상과 일치 확인 |
| hardware id | 엉뚱한 ECU 차단 |
| 현재 app version | rollback(낮은 버전) 차단 |
| active slot | 어느 inactive slot에 쓸지 결정 |
| last update result | 이전 결과 확인 |

> **통신이 "성립"하는 결정적 지점**: `0x22`로 상대를 확인하고, `0x27` seed-key 인증을
> **Secure World의 키 계산**으로 통과하는 순간. unlock secret이 TEE 안에 있어
> Normal World가 털려도 올바른 key를 못 만든다 → 임의 펌웨어 주입 불가.

### 3.6 Phase 4 — 전송(설치)

```
0x31 RoutineControl   → inactive slot erase
0x34 RequestDownload  → 주소/크기/포맷 협상, max block size 응답
0x36 TransferData     → 펌웨어 블록 전송 (반복, sequence counter)
0x37 RequestTransferExit → 종료
0x31 RoutineControl   → Secondary가 받은 이미지 hash/서명 재검증
```

### 3.7 Phase 5 — 활성화 & 확인

```
boot flag → new slot (pending)
0x11 ECUReset → reboot → bootloader가 서명/CRC 확인 후 부팅 → self-test
0x22 ReadDataByIdentifier → 새 app version 재조회 → 기대값 일치 시
   CommitInstalledVersion(ecu, version, hash)*  ← TEE에 버전 commit (rollback 차단)
실패 시 → bootloader가 previous slot으로 자동 rollback → 안 되면 SAFE_STATE
```

### 3.8 Phase 6 — Primary → 서버 결과 보고

```
ECU manifest(JSON) 구성 [NW]
  → CMD_SIGN_ECU_MANIFEST : serial 일치 확인 후 ECDSA P-256 서명(64B)
  → vehicle manifest 서버 전송
  → 서버가 등록된 ECU 공개키로 검증 → campaign 결과/버전 기록
```

### 3.9 교환 값 한눈에

| 구간 | 핵심 교환 값 | 키 / Secure World |
|---|---|---|
| Provisioning | 공개키·serial·CSR ↔ 인증서 | `PROVISION_KEY`(생성), `GET_PUBLIC_KEY` |
| 서버↔Primary | mTLS 인증서 | `TLS_KEY_OP` (ECDH) |
| 서버→Primary | metadata 4종 + 펌웨어(hash/version) | (검증은 NW) |
| **Primary→Secondary 조회** | serial·hw id·version·slot (`0x22`) | — |
| **Primary→Secondary 인증** | seed ↔ key (`0x27`) | `DeriveUdsSecurityKey`* (Secure World) |
| Primary→Secondary 전송 | 펌웨어 블록 (`0x34/36/37`) | — |
| Primary→서버 보고 | 서명된 manifest | `SIGN_ECU_MANIFEST` |

---

## 4. Secondary ECU에 TEE/키생성/무결성 검증이 가능한가 (스펙 검토)

### 4.1 먼저: "TEE" 종류 구분

| 종류 | 도는 곳 | STM32에서 |
|---|---|---|
| 풀 TEE (OP-TEE) | Cortex-**A** + TrustZone-A (Linux 위) | ❌ 불가 — STM32는 MCU, Linux 못 돌림 |
| TrustZone-M | Cortex-**M33/M23/M55** (ARMv8-M) | ⚠️ **특정 칩만** (U5/H5/L5) |
| Secure boot + 암호가속기 + RDP | 거의 모든 STM32 | ✅ 가능 (TEE는 아니지만 실질 보호) |

> 본 설계의 기본 입장(다른 문서와 일치): **TEE(키 금고)는 Primary가 담당**,
> Secondary는 TEE 없이 **secure boot + 이미지 재검증**이 필수, HSM/secure element는 "가능 시" 옵션.
> 따라서 추천 칩(STM32F4/F7/H7)으로 **기본 설계는 충분**하다.

### 4.2 칩별 능력

| 칩 | 코어 | TrustZone-M | TRNG | 암호가속 | ECC(PKA) | 비고 |
|---|---|---|---|---|---|---|
| STM32F4 | M4 | ❌ | ✅ | 일부(AES/HASH) | 제한적 | 기본 실험용 |
| STM32F7/H7 | M7 | ❌ | ✅ | AES/HASH | H7 일부 ✅ | 성능 높음, TZ 없음 |
| STM32**U5/H5/L5** | M33 | ✅ | ✅ | AES/HASH | ✅ | **Secondary에 TEE 원하면 이쪽** |

### 4.3 키 생성

- **가능.** TRNG로 엔트로피 확보 → PKA로 ECDSA/ECDH 키쌍 생성.
- M33 칩이면 키를 **Secure world에만** 격리 가능, M4/M7이면 **RDP L2 + WRP** 또는
  **외장 Secure Element(STSAFE-A110)** 로 보호(= Secondary용 HSM 등가물).
- 단, 본 설계에서 Secondary 키는 **필수 아님**(서명 검증만 하면 됨).

### 4.4 암호화 알고리즘 적용

| 용도 | 알고리즘 | STM32 실현 |
|---|---|---|
| 펌웨어 무결성 | **SHA-256** | HASH 가속기 / 소프트웨어 |
| 펌웨어 서명 검증 | **ECDSA P-256 / Ed25519** | PKA(H7/U5/H5) 또는 소프트웨어 |
| 메시지 인증(전송) | **AES-CMAC** | AES 가속기 |
| 대칭 암호(필요 시) | **AES-128/256 GCM** | AES 가속기 |
| 키 합의(세션) | **ECDH P-256** | PKA |

> 키 길이/알고리즘은 Primary와 일치(P-256, SHA-256)시켜 상호 검증을 단순화한다.

---

## 5. Primary ↔ Secondary 패킷 안전 전달

### 5.1 현재 설계 = "전송 암호화"가 아니라 "끝점 검증"

```
서버 ──검증된 펌웨어──► Primary ──[CAN 평문 전송]──► Secondary
                                      (이 구간 미보호)        │
                                                    받은 이미지를
                                                    hash/서명 재검증 ◄─ 여기서 변조 차단
```

- ✅ 막음: **변조된 펌웨어 설치** (Secondary 재검증으로 reject)
- ❌ 현재 범위 밖: CAN **도청**, **replay**(옛 정상 패킷 재전송), 세션 가로채기, seed-key 재생

### 5.2 강화 방안 (전송 구간 보안 추가 시)

| 방식 | 보호 내용 | 차량 적용 |
|---|---|---|
| **SecOC** (AES-CMAC + freshness counter) | 메시지 **인증 + replay 차단** | 양산 표준. STM32 AES 가속기로 가능 |
| 보안 세션 키 (0x27 후 ECDH로 세션키 합의) | 플래싱 세션 **암호화/MAC** | 설계 필요 |
| MACsec/IPsec | Ethernet 구간 | CAN엔 부적합 |

**SecOC 적용 시 패킷 구조(개념)**

```
[ UDS PDU payload ] [ Freshness Counter ] [ CMAC(truncated) ]
        │                    │                   │
   실제 데이터         replay 방지          위변조 검증 (Primary/Secondary 공유 키)
```

> CAN은 프레임이 작고 TLS가 무거워 **전송 보안은 TLS가 아니라 SecOC로** 잡는 것이 표준이다.
> SecOC 키 역시 Primary 측은 TEE에 보관하는 것이 바람직하다.

---

## 6. AUTOSAR 표준과의 차이 & 극복

원칙: **풀 스택 재구현이 아니라, 외부 프로토콜은 표준대로(호환), 내부는 단순화하되 매핑 문서화, 안 한 것은 명시.**

| 레이어 | AUTOSAR | 우리 구현 | 극복 |
|---|---|---|---|
| Primary 오케스트레이션 | Adaptive UCM/V-UCM | aktualizr + orchestrator | 매핑(상태머신 모사) |
| Secondary 진단 스택 | DCM+CanTp+… 풀 BSW | 최소 UDS server | 외부 UDS/ISO-TP는 표준대로(호환), 내부 단순화 |
| 전송 보안 | SecOC | (현재) 끝점 검증 | SecOC 최소 구현 또는 범위 제외 명시 |
| 암호 추상화 | CSM/CryIf/KeyM | OP-TEE TA | TA를 Crypto Driver/KeyM 등가물로 매핑 |
| 키 저장 | SHE/HSM slot | TrustZone / (Secondary)RDP·SE | 등가 매핑 |

---

## 7. 한계 및 향후 과제

- Secondary 전송 구간 기밀성/replay 방어(SecOC) 미구현 → 강화 대상
- TEE 확장 command(`DeriveUdsSecurityKey`, `CheckRollback`, `CommitInstalledVersion`) 미구현
- 풀 AUTOSAR BSW 미포팅(의도적 단순화) — wire-level 호환으로 대체
- 인증서 만료/폐기/갱신 정책 미구현
- 전원 차단/activation 실패 복구 시나리오 실측 검증 필요

---

## 8. 참고

- 로컬 구현: `aktualizr-tee/` (`ta/aktualizr_ta.h`, `ta/aktualizr_ta_*.c`)
- 관련 문서: `secondary_ecu_tee_autosar_design.md`, `aktualizr_trustzone_key_tls_summary.md`
- 표준: ISO 14229-1(UDS), ISO 15765-2(ISO-TP), AUTOSAR CP(DCM/CanTp/SecOC), Uptane 2.1.0
