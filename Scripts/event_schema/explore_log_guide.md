# 탐색 정책에서 로그까지 따라가기

경로 설정 (Bash).

```bash
REPO=<레포 클론 폴더>
L=<tar를 푼 폴더>
export LC_ALL=C
```

정렬·견줌 차례가 로케일마다 달라 숫자가 바뀌므로 `LC_ALL=C`로 통일한다.

`cat r26.explore74.tar.part* | tar -xf -`로 풀면 `$L/round74/`가 생긴다 (logs-r26 릴리즈 노트 — link removed for double-blind review). 확인은 `REPO=.`, `L=lab/runs/explore`로 했다. 아래 명령은 tar를 푼 뒤 회차 74 폴더만 읽는다.

근거: `A:41` = A의 41줄.

| 약자 | 파일 |
|---|---|
| A | `Script/explore_async.py` |
| F | `Script/explore_fuzz.py` |
| R | `Script/round_runner.py` |
| P | `Src/nt/ExplorePolicy.cpp` |
| S | `Src/nt/Syscall.cpp` |
| E | `Src/EventLog.cpp` |

`A record`는 그 파일의 이름을 가리킨다. 코드 변경으로 줄 번호가 밀리면 이름으로 `grep -n` 한다.

## 1. 파일 짝 (지도)

| 무엇 | 어디 | 근거 |
|---|---|---|
| 실행 요약표 | `$REPO/lab/explore/round74/async-p.csv`. 실행당 한 줄 | A:41 `ASYNC_COLUMNS`, A:864 |
| 샘플 요약표 | `$REPO/lab/explore/round74/async-p-samples.csv` | A:44 `ASYNC_SAMPLE_COLUMNS`, A:868 |
| 설정·세션 | `$L/round74/async-p.json`: settings,sessions; 같은 폴더 runner.json | A:744, A:761 `ledger`, `write_runner` |
| 자식 정책 | `$L/round74/policies/<sha>/<id>.json` | `Script/explore_drive.py:171` `policy_path` |
| 기준 정책 | `$L/round74/policies/empty.json` = `{"id":"empty","rules":[]}` | `Script/explore_drive.py:32` `BASE_ID`, `policy_text` |
| 실행 폴더 | `$L/round74/<set>/<sha>/<id>/` | R:985 `write_meta` |
| 실행 파일들 | `events.jsonl.zst,diag.log.zst,blocks.txt.zst,meta.json`; `stdout.txt,stderr.txt,time.txt`도 가능 | R:96 `EXPLORE_BLOCKS_FILE`, `write_meta`, `start_pack` |
| 짝 확인 | 표 `(set,sha256,policy)` → 실행·정책. meta의 `policy.id,policy.sha256` = 정책 이름·해시 | R `write_meta` |

**주의:** 레포에는 표 둘만, tar에는 정책·로그가 있다. 요약표는 이번 tar에 없다 (다음 로그 릴리즈부터 같이). 확인:

```bash
git -C "$REPO" ls-files lab/explore/round74
```

| 변형 | 달라지는 부분 | 근거 |
|---|---|---|
| 고르개 | `paper→p`, `ours→o`, `prio→r`: 정책 `pNNN/oNNN/rNNN`, 표 `async-p*/async-o*/async-r*` | A:55 `PICK_PREFIX` |
| 벽시계 `--wall-s` | 같은 파일. 샘플 표 10칸 추가. empty 재사용 가능 | A:47 `WALL_SAMPLE_COLUMNS`, A:381 `base_run` |
| fork | 실행 표에 `via,fork_seq,slot_s`; 샘플 표에 `seeds,chains,seed_wall_s,branched,fallback,lost,asks,unrun` 추가. 씨앗 `sNNN` | A:51 `FORK_COLUMNS`, A:52 `FORK_SAMPLE_COLUMNS`, A:952 |
| 옛 드라이버 | `explore_fuzz.py`의 `fuzz-<팔>.csv` | F:77 `FUZZ_COLUMNS`, F:839 |

벽시계 추가 칸 (A:579 `wall_summary`): order 순서, base_from 출처 (run/회차), base_wall_s 기준 초, start_utc 시작, wall_s 창 초, run_wall_s 실행 초 합, core_use 합÷(창 초×칸 수), cpu_s CPU 초, gens 세대, fills 보충 수. 코드로 확인했다.

## 2. 요약표 칸

실행 표 **19칸**. 빈칸≠0. A:540 `record`, A:381 `base_run`, A:304 `run_meta`, A:511 `record_child`, A:484 `significance`; R:1163 `result_word`.

| 칸 | 뜻·빈칸일 때 |
|---|---|
| set | 묶음 |
| sha256 | 샘플 해시 |
| policy | 정책 id |
| parent | 부모 정책 id. 기준 빈칸 |
| epoch | 부모를 꺼낸 차례. 기준 0 |
| launch | 샘플 안 띄운 차례 |
| finish | 샘플 안 끝난 차례 |
| start_utc | 시작 UTC. meta 불완전 시 빈칸 |
| limit_s | 실행 제한 초 |
| wall_s | 경과 초. meta 불완전 시 실행기 측정 |
| result | timeout/signal=N/exit=N; meta 불완전 시 meta |
| rules | 상속 포함 전체 규칙 수. 기준 0 |
| ops | 새 op → 고침 op~·뺌 op- → 새 clock. 세미콜론 구분. 기준 빈칸 |
| rejected | 1은 거부: 이벤트 없고 stderr에 policy load failed (F:573 scan_task) |
| new_queries | 새 질문 수. 기준·읽기 실패면 빈칸 |
| new_items | 새 항목 수. 기준·읽기 실패면 빈칸 |
| new_blocks | 새 블록 수. 기준·읽기 실패면 빈칸 |
| kept | 새것 있어 보관하면 1. ours는 항목·블록만. 기준 빈칸 |
| significance | 전체 고유 수 가중합. 기준·읽기 실패면 빈칸 |

자식 = 부모 규칙 (고침·뺌 반영) + 새 규칙. ops는 전체 정책이 아니다 (A `PaperPicker.draw,mutate`).

| 셈 | 기준 | 근거 |
|---|---|---|
| 새것 | **그 샘플에서 먼저 끝난 실행들의 합집합**과 비교. 읽기 성공한 kept=0 실행도 합침 | A `record_base,record_child` |
| 질문 | (syscall, obj_name 또는 value_name, 성공?). 빈 이름·탐색 줄 제외 | F:464 `FuzzScan.feed` |
| 성공? | status < `0x80000000`. 실패끼리는 묶음 | F:231 `nt_success` |
| 항목 | 탐색 줄 제외 | `Script/explore_eval.py:140` `ItemScan.feed` |
| 블록 | blocks.txt의 서로 다른 줄 | `Script/explore_eval.py:324` `read_blocks` |
| exe 자리 변경 | 정책에 image_dir·image_path가 있으면, 경로 칸 (obj_name·value_name·path·texts)의 바뀐 exe 폴더 (image_path면 이름까지)를 기준 실행의 것으로 되돌려 센다. 자리만 다른 경로는 새 질문·항목·블록으로 안 센다 | F:173 `fold_image_event`, F:192 `fold_image_blocks`, F:573 `scan_task` |
| significance | 기본 `100×항목 + 10×질문 + 블록`. 실행 전체 고유 수. 무게는 async-p.json의 settings.weights | A `significance,settings`, A:1741 |

샘플 표는 **11칸**이다 (A:44, A:590 `summary`).

| 칸 | 뜻 |
|---|---|
| `set,sha256` | 묶음·샘플 해시 |
| `base` | 기준 읽기 결과, 없으면 빈칸. ok는 읽기 성공 |
| `accesses` | 기준의 변경 가능 접근 수 |
| `runs,kept` | 기준 뺀 자식 수·보관 수 |
| `epochs,refills` | 부모를 꺼낸 횟수, 에너지를 다시 채운 횟수 |
| `budget_s,spent_s` | 예산 초, 기준 포함 과금 초 (min(wall_s,limit_s)의 합, 예산 상한) |
| `end` | budget 예산 끝, exhausted 자식 없음, cap 수 상한, wall 창 끝, stop 실행 중간에 멈춤 (A:1712); 진행 중 빈칸 |

근거: A `record,next_run,refill,summary,main`.

| meta.json 칸 | 뜻 (R:985 `write_meta`) |
|---|---|
| `sha256,set; start_utc,wall_s` | 샘플 해시·묶음; 시작 UTC·초 |
| `exe,box_exe` | 원본·상자 안 샘플 경로 |
| `exit_code,signal,timed_out` | 종료 코드·시그널·시간 초과 |
| `max_rss_kb` | 최대 상주 메모리 KB |
| `diag_bytes,events_bytes` | 압축 전 크기 |
| `events_zst_bytes,diag_zst_bytes,pack_s` | 압축 크기·시간 |
| `policy` | id,path,sha256 (정책 파일 해시) |
| `cut` | 중단 사유가 있을 때 |

## 3. 정책 파일 칸

| 위치 | 칸·제약 | 근거 |
|---|---|---|
| 겉 | id: 1~64글자, `0-9 A-Z a-z . _ -`만. rules: 배열. 모르는 키 무시 | `Src/nt/ExplorePolicy.h:12`; P:367 `ST_EXPLORE_POLICY_FILE`, P:385 `_IsPolicyId` |
| 규칙 8칸 | syscall 질문, target 대상, nth 몇 번째, op 연산자, status 실패 상태, value 바꿀 값, world 넣을 경로, type 레지스트리 값 형 | P:342 `ST_EXPLORE_RULE_FILE::OnSync` |
| 숫자 글 | status,value,type: `0x` + 1~8자리 16진 | P:401 `_ReadRuleHex` |

'몸' = 그 syscall에 원래 대답하는 코드. 안 쓰는 칸은 빼거나 빈 글 (nth는 빼면 0). image_dir·image_path·clock·cpuid 넷은 syscall 질문에 걸지 않아 syscall·target·status·type이 비고 nth 0이어야 한다 (image_*는 value, clock·cpuid는 world도 빔).

| op (7개) | 하는 일·쓰는 칸 | 허용 값 근거 | 몸·표시·등급 |
|---|---|---|---|
| fail | 실패로 답함. syscall,target,nth,status | P:62 arrExploreFail*, P:91 arrExploreFail. status 생략은 표 첫 값 | 몸 생략, syscall, LC |
| sub | 성공한 몸의 출력 덮기. syscall,nth,value; target 빈 글만 | P:39 arrExploreSub, P:22 arrExploreLanguages | 몸 호출, 출력 쓰기 성공 시 syscall, LC |
| succeed | 파일·키·값·뮤턴트 넣기. syscall,target,nth,world; 값만 type | P:101, P:189, P:193, P:196 arrExploreSucceed*, P:476 _ReadSucceedRule | 몸 호출·status 보존, 넣은 syscall, SC |
| image_dir | 첫 exe 폴더. world | P:503 _ReadImageDirRule의 arrDirectories | image_map, SC |
| image_path | 첫 exe 폴더·이름. world | P:585 _ReadImagePathRule | image_map, SC |
| clock | 시계 배율. value | P:146 arrExploreClockRates: 0xa,0x64,0x3e8 | 첫 KiUpdateTime phase, SC |
| cpuid | 잎 1 ECX 비트 31. value | P:168 arrExploreCpuidHypervisorBits: 0x0 | 첫 CPUID phase, SC |

이름은 `sub`다 (P:637 `_ReadExploreOperation`). image_dir/image_path는 합쳐 하나, clock·cpuid도 각각 하나만 가능하다 (P:667 `_TakeUniqueExploreOperation`).

| 허용 범위 | 값·제약 | 근거 |
|---|---|---|
| fail | NtOpenKey·NtOpenKeyEx: `0xc0000034`. NtQueryAttributesFile: `0xc0000034,0xc000003a`. NtOpenFile·NtCreateFile (FILE_OPEN만): `0xc0000034,0xc000003a,0xc0000022`. 차례로 이름 없음·경로 없음·접근 거부. status 생략은 첫 값 | P:62~96 arrExploreFail* |
| sub | NtQueryDefaultLocale·NtQueryInstallUILanguage. `0x0401,0x0407,0x0409,0x040C,0x0411,0x0412,0x0416,0x0419,0x041F,0x0422,0x0804,0x0C0A` | P:39 arrExploreSub, P:22 arrExploreLanguages |
| succeed | 파일: NtOpenFile·NtCreateFile·NtQueryAttributesFile·NtQueryFullAttributesFile. 키: NtOpenKey·NtOpenKeyEx. 값: NtQueryValueKey. 뮤턴트: NtCreateMutant·NtOpenMutant | P:101, P:189, P:193, P:196 arrExploreSucceed* |
| NtCreateMutant | OBJ_OPENIF (`0x80`) 없으면 diag `skipped … obj_openif_missing`로 건너뜀 | S `_PrepareExploreBody` |
| world | 파일 C NT 경로, 키·값 하이브 밑, 뮤턴트 세션 1. 값 외에는 target과 끝을 맞춤 | P `_ReadSucceedRule` |
| type | 값에만 0x1 REG_SZ (빈 글), 0x4 REG_DWORD (0). 생략은 REG_SZ | P:451 _ReadExploreWorldType |
| image_dir | 프로필 밑 AppData\Roaming, AppData\Local\Temp, C:\ProgramData | P `_ReadImageDirRule` |
| image_path | `C:\` 시작, 출력 가능한 ASCII, 259바이트 이하. 폴더+이름 (조각 둘 이상). 빈·`.`·`..` 조각과 `/:*?"<>\|` 금지. 부모가 시스템 경로 표 (System32·그 언어·하위 폴더·Windows 아래 폴더)에 걸리면 거부. 파일 이름은 상자 안 exe 이름과 같아야 하며, 다르면 거부 이유 `image` | P `_IsImagePathText`, `_IsImagePathParent`, `MatchExploreImageName`; `Src/main.cpp:442` |

| 맞추기 | 규칙 | 근거 |
|---|---|---|
| target | obj_name/value_name 바이트 비교. 상대 이름은 obj_root 밑 조각. 빈 글은 모든 대상 (sub는 빈 글만) | S:1231 _FindExploreTarget; P:802 MatchExploreRule |
| nth | 0은 매번, N은 N번째. 실행 전체·모든 프로세스 공유, 은퇴 전에도 셈 | P MatchExploreRule |
| 여러 규칙 | 모두 세고, 적용할 첫 규칙은 파일 차례 | 같은 함수 |
| 적용 | syscall 변경은 ntdll 엔진 은퇴 뒤·인자 복사 성공 때 | S:1249 _IsExploreEligible |
| NtCreateFile | FILE_OPEN 처분만 셈 | S:1174 _IsExploreCallCounted; P arrExploreFail |
| 거부 | stderr `policy load failed: <경로>: file\|json\|id\|rules\|image`, 종료 1, 이벤트 로그 열기 전 | `Src/main.cpp:446` 및 호출부 |
| 성공 | diag `explore policy id=… rules=…` | `Src/main.cpp:475` |

## 4. 이벤트 로그의 탐색 표시

| 칸 | 값·조건 | 근거 |
|---|---|---|
| by (4개) | default,service,team,explore. syscall에는 늘, image_map·phase에는 탐색 때만 | `Src/EventLog.h` E_SYSCALL_BY; E:1396 arrBy, E _Fill*Explore |
| explore.rule | rules의 0부터 번호, JSON 숫자 | E:259 ST_SYSCALL_EXPLORE_EVENT::OnSync |
| explore.op,grade | op 글자, 등급 글자 | 같은 구조체 |
| explore.value | sub·clock·cpuid만. 0x%llx 꼴: 정책 "0x0407" → 줄 "0x407" | E _FillPhaseExplore, WriteSyscall |
| explore.world | succeed로 넣은 줄·image_dir·image_path만 | S:1127 _WriteSyscallEvent; E:1105 |

explore는 **5칸**, syscall 맨 끝이다 (E:631 SyncAnswerFields).

| 등급 (2개) | 뜻·op |
|---|---|
| SC | 세계 (파일·레지스트리·이름 공간·exe 자리·시계·CPU) 변경: succeed,image_dir,image_path,clock,cpuid |
| LC | 세계 그대로, 계약 안 대답 변경: fail,sub |

근거: P:109 FindExploreGrade, `Src/nt/ExplorePolicy.h` EXPLORE_GRADE_*. 출처: S2E 일관성 모델 (`_workspace/orchestrator/382_behavior-proposal.md:32`). RC는 엔진에 없다.

줄 발췌 (해시 생략):

| 종류·정책 | 실제 줄 발췌 | 근거 |
|---|---|---|
| syscall fail · 003864339acf…/p002 | `{"seq":12755,"name":"NtOpenKeyEx","by":"explore","explore":{"rule":0,"op":"fail","grade":"LC"}}` | S _AnswerExplorePolicy |
| syscall succeed · 같은 샘플 p001 | `{"seq":78202,"name":"NtQueryValueKey","explore":{"rule":1,"op":"succeed","grade":"SC"}}` (world도 있음) | S _PrepareExploreBody |
| syscall sub · 1fbc703275e2…/p113 | `{"seq":3872,"name":"NtQueryInstallUILanguage","explore":{"rule":12,"op":"sub","grade":"LC","value":"0x407"}}` | S _SubstituteExploreOutput |
| image_map · cc0f26f1393c…/p099 | `{"seq":6,"fn":"MmMapViewOfSectionEx","explore":{"rule":4,"op":"image_dir","grade":"SC"}}` (world 있음) | `Src/nt/AddressSpace.cpp:391`. 뿌리 exe, pid·tid 없음 |
| image_map · e3566acdea5e…/p088 | `{"seq":6,"ev":"image_map","explore":{"rule":18,"op":"image_path","grade":"SC"}}` (world도 있음) | 같은 곳 |
| phase clock · cc0f26f1393c…/p099 | `{"seq":197,"fn":"KiUpdateTime","explore":{"rule":1,"op":"clock","grade":"SC","value":"0xa"}}` | `Src/nt/Scheduler.cpp:396` _MarkExploreClock, 첫 한 번 |
| phase cpuid · 2faf432068fd…/p456 | `{"seq":766,"fn":"CPUID","explore":{"rule":2,"op":"cpuid","grade":"SC","value":"0x0"}}` | `Src/nt/SetupMeasure.cpp:227` _MarkExploreCpuid, 첫 한 번 |

| 표시가 없는 때 | 확인할 곳 |
|---|---|
| 질문이 안 옴·nth 불일치·은퇴 전 syscall | P MatchExploreRule, S _IsExploreEligible |
| succeed 대상이 이미 있음 (본 수만 셈) | S _PrepareExploreBody |
| succeed 넣기 실패·조건 누락 | diag WARN `explore succeed add_failed`, `explore succeed skipped … obj_openif_missing` |
| sub 몸 실패·미응답·출력 쓰기 실패 | S _SubstituteExploreOutput |
| CPUID를 안 물음 | _MarkExploreCpuid 호출부 |

탐색 줄은 접지 않는다 (E:95 _EventFoldKey). `--deep-branch`는 rule을 새 정책 차례로 고친다 (E:760 _RemapEventRule).

## 5. 따라가는 법 — 예시 하나

예시: 003864339acf….

```bash
S=003864339acfd0219e7704afef2dee303e3151d687ac5b864475955b3bf8ace8
awk -F, -v s="$S" 'NR==1 || $2==s' "$REPO/lab/explore/round74/async-p.csv"
cat "$L/round74/policies/$S/p002.json"
```

| 정책 | 확인한 요약 |
|---|---|
| empty | timeout, 규칙 0 |
| p001 | timeout, 규칙 3, succeed;succeed;succeed, 새 질문 1 |
| p002 | timeout, 규칙 1, fail, 새 질문 259, 새 블록 88 |
| p003 | 제한 60초, succeed;fail;clock |

p002 = NtOpenKeyEx, target `000000000016`, nth 0, fail, status `0xc0000034` (P MatchExploreRule, S _AnswerExplorePolicy).

첫 차이와 뒤 두 줄 (압축 해제 기준):

```bash
cmp <(zstd -dc "$L/round74/pfuzzer/$S/empty/events.jsonl.zst") <(zstd -dc "$L/round74/pfuzzer/$S/p002/events.jsonl.zst")
zstd -dc "$L/round74/pfuzzer/$S/empty/events.jsonl.zst" | sed -n '12083,12085p'
zstd -dc "$L/round74/pfuzzer/$S/p002/events.jsonl.zst" | sed -n '12083,12085p'
```

cmp 종료 1: line **12083**. 파이프가 먼저 끊겨 zstd에 Broken pipe가 찍힐 수 있다.

| 실행 | seq 12755 | 바로 뒤 |
|---|---|---|
| empty | status 0x00000000, by team, out KeyHandle | NtQueryValueKey로 PackedCatalogItem 두 번 읽기 |
| p002 | status 0xc0000034, by explore, rule 0·fail·LC | 값 읽기 없이 NtClose |

표시·새 블록 수:

```bash
zstd -dc "$L/round74/pfuzzer/$S/p002/events.jsonl.zst" | grep '"by":"explore"'
comm -13 <(zstd -dc "$L/round74/pfuzzer/$S/empty/blocks.txt.zst" | LC_ALL=C sort -u) <(zstd -dc "$L/round74/pfuzzer/$S/p002/blocks.txt.zst" | LC_ALL=C sort -u) | wc -l
```

표시 **2줄** (seq 12755,81056), nth 0이라 매번 적용한다. 블록 **88**, empty와 비교해도 표와 같다.

질문은 empty·p001 합집합과 비교한다 (jq 필요). 이 jq 식은 간단판이다. status는 늘 `0x` + 8자리라 첫 자리 0~7이면 성공으로 본다. image_dir·image_path 정책이면 도구는 경로를 접어 세므로 (2절) 이 식과 숫자가 다를 수 있다.

```bash
Q='select(.ev=="syscall" and .by!="explore") | (.obj_name // .value_name // "") as $t | select(($t|type)=="string" and $t!="") | [.name,$t,(.status|test("^0x[0-7]"))]'
comm -13 <(for P in empty p001
do
zstd -dc "$L/round74/pfuzzer/$S/$P/events.jsonl.zst"
done | jq -cr "$Q" | LC_ALL=C sort -u) <(zstd -dc "$L/round74/pfuzzer/$S/p002/events.jsonl.zst" | jq -cr "$Q" | LC_ALL=C sort -u) | wc -l
```

결과 **259** (F FuzzScan.feed,nt_success; A record_child).

p001 대조:

```bash
cmp <(zstd -dc "$L/round74/pfuzzer/$S/empty/events.jsonl.zst") <(zstd -dc "$L/round74/pfuzzer/$S/p001/events.jsonl.zst")
cat "$L/round74/policies/$S/p001.json"
zstd -dc "$L/round74/pfuzzer/$S/p001/events.jsonl.zst" | grep '"by":"explore"'
```

첫 차이 **77194줄** (seq 77866). rule 0은 succeed·SC·world, rule 1은 seq 78202다. rule 2의 MaxRpcSize 질문·표시는 없다.

## 6. 공통 칸은 가리키기만

| 더 볼 것 | 문서 |
|---|---|
| seq,ev,pid,tid,rip,num,name,args,obj_*,status,out 등 | `event_schema/export_handover.md` “7. 대표 변환 결과” (원본 예), “8. 변환기 규칙 짧게” |
| 원본 줄과 변환 결과 | `_workspace/00_planner/event-export.md` “원본 줄 → 가는 곳” |
| repeat 펼치기 | R `cmd_unfold`; logs-r26 릴리즈 노트 (link removed for double-blind review) |

기준 첫 세 줄:

```bash
python3 -B "$REPO/Script/round_runner.py" unfold "$L/round74/pfuzzer/$S/empty/events.jsonl.zst" | sed -n '1,3p'
```
