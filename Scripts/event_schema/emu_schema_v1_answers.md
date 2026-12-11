# 이벤트 스키마 v1 — 빼거나 줄여도 되는지: PEtri 답

> 날짜: 2026-11-13 · 기준: PEtri `f367ea1` (`engine/`, 룰 527개 `rules/behavior/`, `docs/event_schema_v1.xlsx`)
> "읽는 곳"은 `파일:줄`. 룰은 ID.
> 답: **필요** / **빼도 됨** / **줄여도 됨** / "(나중)" = 지금 읽는 곳이 없어서 빼되, 쓰게 되면 그때 넣음.
> D3 목록은 따로: `docs/emu_d3_names.csv`
>
> 나눈 기준: **에뮬레이터만 아는 사실은 그대로 에뮬레이터가 줍니다** (게스트 메모리 안의 값, 핸들이 가리키는 대상, 누가 불렀나, 기본 대답이었나).
> 뺀 것은 둘뿐입니다. ① 같은 로그의 다른 칸을 바꿔 쓴 것 (`"h"+raw`, `"call-"+seq`, `va − base`, `module_id` → 이름). PEtri가 똑같이 다시 만들 수 있어 정보가 줄지 않습니다. ② 지금 읽는 곳이 없는 것 ("나중").

## 한눈에

| ID | 답 | 한 줄 |
|---|---|---|
| A1 | 줄여도 됨 | `run.start` 한 줄에만. PEtri 읽기 단계가 줄마다 채움 |
| A2 | 줄여도 됨 | `call_id` 삭제, `parent_seq` OK. **`parent_api`는 꼭** |
| A3 | 빼도 됨 | 인자는 이름으로 찾음 |
| A4 | 빼도 됨 | 정수·포인터 `decoded` 없으면 `raw`를 읽음. **단 `NtUnmapViewOfSection(Ex)`의 `region`은 필요** |
| A5 | 줄여도 됨 | `handle_id`만 빼기. `type:"handle"`·`object`는 남김 |
| A6 | 줄여도 됨 | `code_location`은 `va`만 남김. `module_name`·`rva`, unload의 `module_name`·`base` 빼기 |
| A7 | 빼도 됨 (나중) | `module.tls_callback`을 아무도 안 읽음. 남기면 `reason_value`만 |
| A8 | 줄여도 됨 | `execution_address` 남기고 `code_location` 빼기 |
| A9 | (B2로 대신) | `api.resolve`는 PEtri가 만듦 |
| A10 | 빼도 됨 (나중) | `guest.exception`을 아무도 안 읽음 |
| A11 | 제안대로 OK | `run.unsupported`는 아무도 안 읽음. 아예 빼도 됨 |
| A12 | 줄여도 됨 | `run.start.root_process` 한 곳만. `image_base` 빼기 |
| A13 | 빼도 됨 | sha256·size·path 다 |
| B1 | 없음으로 봐도 됨 | + 부탁 하나 (속 syscall이 default면 api.call도 default) |
| B2 | 빼도 됨 | PEtri가 `GetProcAddress` api.call에서 만듦. forwarder 쓰는 룰 없음 |
| B3 | 줄여도 됨 | 룰 없음. 2값 OK, 시스템 판정에는 안 씀 |
| B4 | 줄여도 됨 | 필요: parent, `direct`, `entered_from.kind`(system/sample), `code_location.va` |
| B5 | 빼도 됨 | `handled`·`handler_address` |
| B6·B7·B8 | 빼도 됨 | `load_reason`·`unload_reason`·`entry_point`. 종료 때 unload 안 내도 됨 |
| B9·B10 | 빼도 됨 | `emulator_version`·`arch`·`file_id` |
| C1 | 빼도 됨 (빼는 쪽이 나음) | 명령어 단위 쓰기는 B-LIB-014를 모든 샘플에서 걸리게 함 |
| C2 | 줄여도 됨 | `region.base` + context만 |
| C3·C4 | 빼도 됨 (나중) | 지금 읽는 룰 0개. 쓰게 될 악성 행위 예시는 본문 |
| C5 | (가) 네 / (나) D3 + 글자 인자 있는 API | 룰 149개가 "아무 API의 글자 인자"를 봄 |
| C6 | 줄여도 됨 | 이름·방향·post_call은 D3 파생만. 글자는 넓게. raw 8개 고정은 안 됨 |
| E1 | OK | 원본 번호 그대로. 합친 api.call은 **들어갈 때 자리·번호** |
| E2 | OK | `return` 칸을 아예 빼 주세요 |

---

## A. 같은 정보가 두 번

**A1 `schema_version`·`run_id` → 줄여도 됨 (`run.start` 한 줄에만)**
- PEtri 안에서는 줄마다 `run_id`를 씀: `rule_matcher.py:527` ("run_id 없는 이벤트는 빠진다"), `state.py` 곳곳.
- 그래도 PEtri 읽기 단계가 모든 줄에 채우면 됨. 지금 PELdr 어댑터도 `run_id`를 직접 만들어 붙임 (`adapters/emu_runner.py:109`).
- `schema_version`은 읽는 곳 없음.

**A2 `call_id`·`parent_call_id` → 줄여도 됨. 단 `parent_api`는 필요**
- 읽는 곳: `derivations.py:65` `_skip_nested_syscall`.
  - 부모 표시가 있으면 `parent_api` 이름을 보고, 그 API가 파생 규칙을 가지면 속 syscall을 버림 (같은 일 두 번 세기 방지).
  - **부모 표시는 있는데 `parent_api`가 없으면 그 syscall을 버림.** 이 칸이 빠지면 API 안 syscall이 전부 사라짐.
- `call_id` 자체는 아무도 안 읽음. 부모는 "있나/없나"만 봄 → `parent_seq`(정수)로 바꿔도 됨 (PEtri가 고침).
- `parent_api` = 부모 api.call의 `callee.symbol`을 그대로 복사. 변환기 일, 본체 수정 없음.
- 같은 API를 여러 번 불러도 헷갈리지 않음: 부모는 이름이 아니라 **그 부름 한 번의 번호**(`parent_seq`)로 가리킴. `call_id`가 `"call-"+seq`였으니 같은 정보.
- 부모를 찾는 일은 변환기가 함: 스레드마다 지금 열려 있는 샘플 부름을 들고 있다가(B4 "깊이"), syscall이 나오면 그 스레드 맨 위 부름의 번호·이름을 붙임. PEtri는 받기만 하고 다시 찾지 않음.

**A3 `arguments[].index` → 빼도 됨**
- 인자는 이름으로 찾음: `derivations.py:1927` `_argument`, `rule_matcher.py:300`(`arg.이름`). `any_arg`·`any_text`는 전부 훑음.

**A4 정수·포인터 `decoded` → 빼도 됨**
- `decoded.value`가 없으면 `raw`를 읽음: `derivations.py:1935` `_value`, `:1943` `_post_value`, `rule_matcher.py:306·442`.
- 정수 out 인자의 `post_call`도 `{"raw":"0x200"}`만 있으면 됨.
- **예외: `NtUnmapViewOfSection(Ex)`의 `BaseAddress`는 `{"type":"pointer","region":{"base":"0x400000","size":65536}}`를 꼭 남겨 주세요.** 제안하신 "`decoded`는 string·bytes·handle·object_attributes일 때만"에 이것 하나를 더해야 함 (엑셀 '인자 풀기' 7행, to_emu.md 13절).
  - 읽는 곳: `derivations.py:311` `_memory_unmap` (`memory.unmap`의 `address`·`size`), `state.py:386` (그 영역 닫기).
  - 왜 에뮬레이터가: 이 syscall에는 크기 인자가 없음. 에뮬레이터는 처리하면서 이미 그 주소를 품은 VAD를 찾음 (`Src/nt/VirtualMemory.cpp` `_FindContainingVad`) → 한 칸만 더 쓰면 됨. 다른 프로세스 대상은 팀원 몸통(`ext/syscall`)에서도 같은 값을.
  - 없으면: PEtri는 자기가 아는 영역만 닫음. 다른 프로세스의 exe 이미지처럼 PEtri가 모르는 영역은 크기를 알 길이 없음.
  - 지금 이걸 쓰는 룰은 아직 없음. 프로세스 할로잉(멈춘 자식의 exe 이미지를 풀고 다른 코드를 채움) 룰에 쓸 예정 (CAPE·Avast 74개 중 10개 샘플에서 14건).
- **`direction`은 핸들 인자에 남겨 주세요.** in 핸들을 가르는 데 씀 (`derivations.py:42`, `state.py:862`).

**A5 `decoded.handle_id` → 줄여도 됨 (`handle_id`만 빼기)**
- `handle_id`는 많이 읽음 (`state.py:883` `_decoded_handle`, `derivations.py` 여러 곳). 그래도 "h"+raw라 PEtri 읽기 단계가 채움 (in = `raw`, out = `post_call.raw`, 반환 = `return.raw`).
- **`type:"handle"`과 `object`는 남겨야 함.** 어느 칸이 핸들인지, 무엇의 핸들인지는 PEtri가 모름.

**A6 `module_name`·`rva` → 빼도 됨. `code_location`은 `va`만 남겨 주세요**
- `module_id`·`module_name`·`rva`는 `va`와 `module.load`로 PEtri가 똑같이 다시 만듦 → 빼도 됨. `entered_from` 안 모듈 칸도 빼도 됨.
- `code_location.va`는 지금 읽는 곳이 없지만 남겨 주세요 (`api.call`·`syscall.call`). 누가 불렀는지는 에뮬레이터만 알고, 값도 그 순간 손에 있음(복귀 주소·pc). 나중에 셸코드가 부른 API를 가를 때 이 값 하나로 됨 (B4).
- `module.unload`는 `module_id`만 읽음 (`state.py:440`). `module_name`·`base` 빼도 됨.
- `module.load`는 그대로 두세요: `module_id`·`base`·`image_size_bytes`·`module_name`·`path`를 읽음 (`state.py:431·499`, 주소 이름표 `state.py:718`, jev 대상 `jev_input.py:132`).

**A7 `module.tls_callback` → 빼도 됨 (나중)**
- 이벤트를 아무도 안 읽음. 남긴다면 `reason_value`만.
- 나중에 쓸 곳: TLS 콜백은 진입점보다 먼저 돌아서, 디버거가 진입점에서 멈추기 전에 디버거 확인·코드 풀기를 하는 데 쓰임. 지금은 `phase=init`인 샘플 쪽 부름으로 대신 볼 수 있음.

**A8 `thread.execute` → 줄여도 됨 (`execution_address` 남기고 `code_location` 빼기)**
- 읽는 곳: B-LOD-004·B-HST-082 `in_range: [$exec.payload.execution_address, …]`, `state.py:342·825`.

**A9 `api.resolve`의 주소 둘 → B2 답으로 대신**
- 남긴다면: `resolved.address` 필요 (`state.py:460`), `result.raw` 빼도 됨, `result.outcome` 필요 (룰 13곳 `result.outcome: success`).

**A10 `guest.exception` → 빼도 됨 (나중)**
- 이벤트를 아무도 안 읽음. 남긴다면 `exception_address` 하나만 (B5와 같이).
- 나중에 쓸 곳: 일부러 예외를 내서 실행 흐름을 숨기기(0으로 나누기·잘못된 주소 읽기 뒤 예외 처리기로 이어 가기), `int 3`·`int 2d`로 디버거 확인 (C4와 같이 봄).

**A11 `run.unsupported`(syscall) → 제안대로 OK**
- `run.unsupported`는 아무도 안 읽음. default는 `syscall.call.return.outcome`에서 읽음 (`outcome.py:70`, `state.py:158`). 그래서 아예 빼도 됨.

**A12 루트 프로세스 → 줄여도 됨 (`run.start.root_process` 한 곳만)**
- 읽는 곳: `state.py:257` `_apply_root_process` (`process_id`·`image_path`·`command_line`·`main_thread_id`), `jev_input.py:107` (`image_path`를 `<sample>`로 가림).
- `process.start(origin=initial)`·`thread.create(origin=initial)` 빼도 됨. 룰은 `origin: spawned`(27곳)·`additional`(6곳)만 봄. 스레드는 처음 보일 때 state가 만듦 (`state.py:570`).
- `image_base` 빼도 됨 (읽는 곳 없음. exe의 `module.load.base`가 있음).

**A13 `run.start.sample` → 빼도 됨**
- sha256: 웹은 올린 파일로 직접 계산 (`web/server.py:140`). CLI 보고서 표시(`result.py:131`, `cli.py:125`)는 PEtri가 파일에서 계산하게 바꿈.
- path: `jev_input.py:107`이 쓰지만, 게스트 글자에는 격리 상자 경로가 안 나옴 → `root_process.image_path`로 충분.
- size: 읽는 곳 없음.

## B. PE_emulator 구조에서는 안 생기거나 비쌈

**B1 API `default` → "없음"으로 봐도 됨**
- `return.outcome`이 비면 PEtri가 성공 판정표로 채움 (`outcome.py:70~80`).
- 부탁 하나 (변환기 일): **그 API 안에서 부른 syscall 중 하나라도 default였으면 그 api.call `return.outcome`도 `default`** 로.
  - 이유: state는 default 효과를 장부에 안 넣음 (`state.py:199`). 안 하면 가짜 대답 위에서 "성공"한 API 효과(예: `RegSetValueEx` → `registry.value_set`)가 장부에 성공으로 들어감.
  - `parent_seq`로 한 번 훑으면 됨. 룰 매칭은 default여도 그대로 함 (PE가 하려던 행위이므로).

**B2 `api.resolve` → 빼도 됨 (PEtri가 api.call에서 만듦)**
- 필요한 것: `GetProcAddress` api.call의 `lpProcName` 글자 (ordinal이면 `raw` 그대로), `hModule` raw, 반환 raw. 샘플이 `LdrGetProcedureAddress(ForCaller)`를 직접 부르면 그것도 (이름 인자를 글자로).
- PEtri가 채움: 요청 이름 = `lpProcName`, 요청 모듈 = `hModule`을 `module.load.base`로 찾음, 주소 = 반환값, 풀린 모듈 = 반환 주소를 품은 `module.load`.
- forwarder(요청·풀림이 다른 경우)를 가르는 룰: **없음.**
  - 주소 이름표(`state.py:454`)는 요청 이름도 같은 주소의 이름으로 넣음. 그래서 요청 이름만으로 `address_symbol` 룰 4개(B-ANA-003 AMSI, B-ANA-004 Bitdefender, B-ANA-005 ETW, B-ANA-039 DbgBreakPoint)가 다 됨. ETW 룰은 `EventWrite`·`EtwEventWrite` 둘 다 목록에 있음.
- 이렇게 해서 안 보이는 것 (에뮬레이터가 내도 export 표를 따로 읽어야 아는 값이라, 지금은 둘 다 모름 → 나중):
  - ordinal로 찾은 함수의 이름.
  - forwarder 끝의 진짜 이름 (예: `HeapAlloc` → `ntdll!RtlAllocateHeap`). 풀린 모듈은 주소로 알아냄.
  - `GetProcAddress` 없이 PEB의 모듈 목록과 export 표를 직접 훑어 찾는 경우 (C3 예시).

**B3 `context.phase` → 줄여도 됨 (2값 OK. 빼도 룰은 안 깨짐)**
- phase를 읽는 룰: 없음.
- PEtri 코드: `result.py:111` `is_system_event`가 `setup`·`system_attach`를 "시스템"으로 봄 → jev 입력에서 뺌 (`jev_input.py:41`), 보고서 `system_only`. `result.py:48·89`는 표시만.
- `init` 안에는 샘플 TLS 콜백·샘플 DLL `DllMain`이 있음 → `init` ≠ 시스템. 그래서 PEtri는 시스템 판정을 `entered_from.kind`로만 하게 고침. phase는 표시용으로만 남음.
- 나중에 소음을 더 잘게 걸러야 하면? 지금 받는 칸으로 다시 만들 수 있음 (B4 끝).

**B4 "누가 불렀나" 넷 → 줄여도 됨**
- 필요:
  - 부모 연결 (`parent_seq` + `parent_api`) — A2.
  - `direct` — `derivations.py:214`. `NtProtectVirtualMemory`는 `direct=true`일 때만 `memory.protection_change`를 만듦 (로더·시스템 DLL의 보호 바꾸기 소음을 거르려고). `code_location`으로 알 수 있으니 `direct` 하나만 주면 됨.
  - `entered_from.kind`의 system 여부 — `result.py:118`. **`kind`만, 값은 `system`/`sample` 2개.** 모듈 칸은 빼기. 시스템 소음 거르기의 바탕이라 이 칸은 꼭 필요.
  - `code_location.va` — 지금 읽는 곳은 없지만 에뮬레이터만 아는 값 (A6).
- 빼도 됨: `code_location`의 `module_id`·`module_name`·`rva`, `entered_from`의 `sample_module`·`sample_memory` 구분과 모듈 칸.
- 만드는 법 힌트: 스레드마다 "샘플 코드 → 시스템 DLL"로 들어간 깊이를 세면 C5의 "맨 바깥 줄"·`parent_seq`·`kind`가 한꺼번에 나옴.
  - syscall 때 깊이 > 0 이거나 `direct`면 `sample`, 아니면 `system`.
  - 콜백으로 샘플 코드가 다시 돌면 그 안에서 부른 것은 새 바깥 줄.
  - 감시(로그로 내는) API가 아니어도 깊이는 세야 함. 안 그러면 감시 안 한 API 안의 syscall이 `system`으로 잘못 찍힘.
- "ntdll이 은퇴하고 나면 entered_from은 비우거나 빼기": PEtri 코드·문서에 근거 없음. 무시하고 위 2값으로 가면 됨.
- 나중에 소음을 더 잘게 거르게 되면: 줄인 값은 지금 받는 칸으로 PEtri가 다시 만들 수 있음.
  - 종료 정리(`shutdown`): 같은 스레드에서 `ExitProcess`·`RtlExitUserProcess` api.call 뒤.
  - 시스템 DLL 초기화 / 샘플 DLL 초기화 (`system_attach` / `graph_attach`): `phase=init` + `kind`.
  - 샘플 exe / 샘플 DLL / 이미지 없는 메모리 (`sample` / `sample_module` / `sample_memory`): `code_location.va` + `module.load` 영역.
  - 6값·4값이 있어도 못 거르는 소음: 샘플 코드 자신(CRT 시작·종료 코드 등)이 부른 것. 이건 단계가 아니라 API 이름·부른 위치로 거를 문제.

**B5 `guest.exception.handled`·`handler_address` → 빼도 됨**
- 읽는 곳 없음 (이벤트 자체를 안 읽음, A10). `exception_code`·`exception_address`·`fault`만이면 충분. 이벤트 통째로 나중도 OK.

**B6 `load_reason` → 빼도 됨** (읽는 곳 없음)

**B7 `unload_reason` → 빼도 됨. 프로세스 종료 때 unload 안 내도 됨**
- unload는 state의 영역 닫기(`state.py:445`)에만 씀. 종료 뒤에는 볼 이벤트가 없음.

**B8 `entry_point` → 빼도 됨** (읽는 곳 없음)

**B9 `emulator_version`·`arch` → 빼도 됨**
- 둘 다 읽는 곳 없음. 버전 자리에 git 커밋 해시를 넣어도 됨 (표시용).

**B10 `file_id` → 빼도 됨** (읽는 곳 없음. 파일은 핸들 `object.name`으로 충분)

## C. 양이 너무 많아짐

**C1 명령어 단위 `memory.read`·`memory.write` → 빼도 됨 (빼는 쪽이 나음)**
- B-LIB-014 (`rules/behavior/lib/write-process-memory.yml`)는 `memory.write` 하나만 있으면 확정. 명령어 단위 쓰기가 같은 이름으로 들어오면 모든 샘플에서 걸림.
- `memory.write`를 쓰는 다른 룰 4개(B-HST-079·080·082·084)는 다른 프로세스 쓰기를 봄 → `WriteProcessMemory`·`NtWriteVirtualMemory` 파생으로 충분.
- `memory.read`는 룰이 안 봄.
- `memory.written_code_execute`를 내려면 에뮬 안에서는 쓰기를 계속 추적해야 함 (로그로 안 낼 뿐).

**C2 `written_by_seq` → 빼도 됨. `region.base` + context면 충분**
- 읽는 곳: B-LOD-005~008 `in_range: [$exec.payload.region.base, …]`·`eq: [$exec.context.process_id, …]`, `state.py:816` `_event_point`.
- `written_by_seq`·`region.size`·`protection`·`writer_process_id`는 읽는 곳 없음.
- (선택) 양 줄이기: 쓴 영역이 처음 실행될 때 한 번, 다시 써야 다시 냄 — 룰은 이것으로 충분.

**C3 `env.peb_access`·`teb_access`·`kuser_shared_read` → 빼도 됨 (나중)**
- 지금 이 칸들을 읽는 룰: 0개. capa에서 옮긴 룰은 API 호출 기준이라 이런 조건이 없음. **v1에서 당장 만들 필요는 없습니다.**
- 다만 나중에 필요해질 가능성이 큽니다. API를 부르지 않고 메모리를 직접 읽는 행위라, API만 보는 도구(capa·CAPE)는 못 보고 에뮬레이터만 볼 수 있는 부분입니다 (`docs/cape_adapter.md:80`).
- 이걸 쓰는 악성 행위 (예):

| 읽는 칸 | 악성 행위 |
|---|---|
| PEB `BeingDebugged`·`NtGlobalFlag`, `ProcessHeap`(→ 힙 Flags·ForceFlags) | 디버거 확인. `IsDebuggerPresent`를 부르지 않고 PEB를 직접 읽어 API 감시를 피함. 패커·로더가 흔히 씀 |
| TEB `ProcessEnvironmentBlock`(`gs:[0x60]`) → PEB `Ldr` | `GetProcAddress` 없이 API 주소 찾기. 모듈 목록과 export 표를 직접 훑고 이름 해시로 비교 (셸코드, Metasploit·Cobalt Strike 스테이저). 이때는 `api.call`도 `api.resolve`도 안 생겨서 이 이벤트가 유일한 흔적 |
| PEB `NumberOfProcessors`·OS 버전 칸 | 샌드박스 확인 (코어 수가 적으면 멈춤), 버전에 따라 다른 코드 실행 |
| KUSER `KdDebuggerEnabled` | 커널 디버거 확인 |
| KUSER 시간 칸 (`TickCount`·`InterruptTime`·`SystemTime`) | `GetTickCount` 없이 시간 재기 → `Sleep`을 건너뛰는 샌드박스 알아채기 |

- 나중에 넣을 때: (가)+(다) — 샘플 코드가 읽은 것만, 칸마다 첫 번. `field`·`address` 빼고 offset·value만 OK (PEtri가 offset으로 이름을 붙임). offset은 PDB로 확인.

**C4 `cpu.special_instruction` → 빼도 됨 (나중)**
- 읽는 룰 0개. `spoofed`·`output` 레지스터도 읽는 곳 없음. **v1에서 당장 만들 필요는 없습니다.**
- C3과 같은 이유로 나중에 필요해질 가능성이 큽니다. API 없이 CPU 명령 하나로 하는 환경 확인이라 API만 보면 안 보임.
- 이걸 쓰는 악성 행위 (예):

| 명령 | 악성 행위 |
|---|---|
| `cpuid` | 가상 머신 확인: leaf 1 ECX 31번 비트(하이퍼바이저 있음), leaf 0x40000000 벤더 글자(`VMwareVMware`·`Microsoft Hv` 등) |
| `rdtsc`·`rdtscp` | 두 번 읽은 차이로 디버거·에뮬레이터의 느림을 알아챔 |
| `int 2d`·`int 3`·`icebp` | 일부러 예외를 내서 디버거가 삼키는지 확인 (A10 `guest.exception`과 같이 봄) |
| `sidt`·`sgdt`·`sldt`·`str` | 시스템 표 주소로 가상 머신 확인 (오래된 방법) |
| `in` (포트 0x5658) | VMware 백도어 포트 확인 |

- 나중에 넣을 때: 위 목록 + 샘플 코드로 한정. 그때는 `output`·`spoofed`도 쓸모 있음 (에뮬레이터가 무엇을 돌려줘서 샘플이 어느 길로 갔는지 보고서에 남길 때).

**C5 `api.call` 범위**
- (가) 맨 바깥 한 줄만 → **네.**
  - "샘플 코드" = 시스템 DLL 이미지 밖 전부: exe, 샘플 DLL, **이미지 없는 메모리(풀린 코드·셸코드)**. 콜백 안에서 부른 것도 포함.
  - 이유: 룰의 `api:` 잎과 파생은 샘플이 부른 이름을 봄. kernelbase 안쪽 줄은 같은 일을 두 번 셈.
  - 이름은 실제로 들어간 export 이름 그대로. forwarder로 이름이 바뀌는 룰 API는 2개뿐 (`SetThreadpoolWait` → `ntdll!TpSetWait`, `WaitForThreadpoolWaitCallbacks` → `ntdll!TpWaitForWait`). PEtri가 별칭으로 처리.
- (나) `RtlEnterCriticalSection`·`RtlAllocateHeap`·`memcpy` → 빼도 됨 (룰·파생에 없음). `GetLastError`는 룰 1개(B-ANA-008)가 써서 D3에 있음.
  - **단, 글자 인자가 있는 API는 D3 밖이라도 내 주세요.** 룰 149개가 `event: api.call` + `any_text`로 "아무 API 호출의 글자 인자"를 봄 (`rule_matcher.py:401`). 예: 샌드박스 사용자 이름, 브라우저 비밀번호 파일 경로, 명령줄.
  - 샘플이 직접 부른 줄만이면 로그 하나에 120줄 이하라 양은 작음 (35,026줄 ÷ 296개).

**C6 인자 풀기 범위 → 줄여도 됨**
- 인자 이름·`direction`·`post_call`: D3의 "파생" 줄만 (API 55묶음, syscall 49묶음) + `arg.이름`을 쓰는 1곳 (`NtQueryInformationProcess`의 `ProcessInformationClass`).
- 글자 풀기(`decoded` string): D3 "룰"의 "글자 인자 풀기" 48개 + C5(나) 이유로 글자 인자가 있는 API 전부.
- 나머지 정수 인자: `raw`만. `any_arg`는 raw로 비교함 (`rule_matcher.py:441`).
- **raw 8개 고정은 안 됨.** PEtri가 9번째 뒤 인자를 읽는 API가 있음: `CreateProcess`의 `lpProcessInformation`(10번째), `ChangeServiceConfig`의 `lpServiceStartName`(9번째)·`lpDisplayName`(11번째).
- 인자 개수·이름·종류는 인자표로: **PEtri가 Microsoft win32metadata로 표(JSON)를 만들어 넘김** (to_emu.md 14절 "정할 것 2"의 답). 표에 없는 API는 인자를 생략해도 됨.

## D. 목록

**D1 PEB·TEB·KUSER_SHARED_DATA 칸**: 지금 없음. 나중 후보와 쓰는 악성 행위는 C3 표.

**D2 특수 CPU 명령**: 지금 없음. 나중 후보와 쓰는 악성 행위는 C4 표.

**D3 API·syscall 이름**: `docs/emu_d3_names.csv` (643줄, 2026-11-13 코드에서 자동 추출)
- 파생 API 55묶음·파생 syscall 49묶음: 이름·방향 + "읽는 인자" 칸을 풀어 주세요 (`derivations.py` `_API_RULES`·`_syscall_derivations`에서 뽑음. 넓게 잡혔을 수 있음).
- 룰 API 539개: "이름만" 442, "정수 인자 원래 값" 49, "글자 인자 풀기" 48.
- `decoded` 모양: 엑셀 '인자 풀기' 시트 + `to_emu.md` 10~16절. 엑셀 예시에 없는데 PEtri가 지금 읽는 모양은 아래.

| 호출 · 인자 | PEtri가 읽는 모양 | 읽는 곳 |
|---|---|---|
| `NtQueryValueKey` `KeyValueInformation` post_call | `{"type":"registry_value_information","registry_type":1,"size":84,"text":"…"}` (글자 아니면 `data_base64`) | `derivations.py:594` |
| `NtEnumerateKey` `KeyInformation`, `NtEnumerateValueKey` `KeyValueInformation` post_call | `{"name":"Run"}` | `derivations.py:575` |
| `NtReadFile`·`NtWriteFile` `IoStatusBlock` post_call | `{"bytes_transferred":4096}` (`information`·`value`도 읽음) | `derivations.py:691` |
| `NtCreateUserProcess` `ProcessHandle` post_call `object` | `{"type":"process","id":"p2","image_path":…,"command_line":…,"creation_flags":"0x4","initial_thread_state":"suspended"}` | `derivations.py:374` |
| `CreateProcess` `lpProcessInformation` post_call | `{"process":{"id":"p2"},"thread":{"id":"t5"}}` (또는 정수 `process_id`·`thread_id`) | `derivations.py:826` |
| `NtSetContextThread` `ThreadContext` | `{"registers":{"rip":"0x2a0000","rcx":"0x0"}}` | `derivations.py:473` |

**D4 phase·entered_from.kind 중 가르는 값**
- `phase`: 룰 없음. 코드는 `setup`·`system_attach`만 "시스템"으로 봤음 → 이제 안 씀 (B3).
- `entered_from.kind`: `system`만 가름. 나머지 셋은 같은 "샘플"로 봄.

## E. 변환기 설계

**E1 `seq` → 원본 번호 그대로 OK**
- 조건: 파일 순서대로 늘 증가 (같은 번호·줄어듦 없음). 띄엄띄엄은 괜찮음.
- PEtri는 자기 번호를 새로 매기고 원본은 `source_seq`로 둠 (`engine.py:63`). 원본 번호가 줄면 멈춤 (`state.py:57` `order.source_seq`).
- 그래서 합친 `api.call` 줄은 **들어갈 때 줄의 번호·자리**에 두세요. 나올 때 쓰면서 들어갈 때 번호를 쓰면 순서가 뒤집혀 멈춤. 속 syscall은 `parent_seq`로 앞줄을 가리킴.

**E2 돌아오지 않은 부름 → OK. `return` 칸을 아예 빼 주세요** (out 인자 `post_call`도)
- PEtri는 결과를 `unknown`으로 둠 (`outcome.py:64`).
- 자기 프로세스 `NtTerminateProcess`처럼 돌아오지 않는 줄은 지금 `return.status = "not_returned"`를 봄 (`derivations.py:410`). PEtri가 "return 없음"으로 보게 고침.

## 덤: 질문 밖인데 더 줄일 수 있는 것

- `syscall.call.return.status`(NTSTATUS 이름): 효과 이벤트에 옮겨 적기만 함 (`derivations.py:1915`) → 빼도 됨.
- `syscall.call.return.outcome`의 success/failure: PEtri가 raw로 계산 (`outcome.py:77`) → `default`일 때만 써 주면 됨.
- `syscall.call.number`, `api.call.callee.module`: 읽는 곳 없음 (이름만 봄).

## PEtri가 할 일 (이 답대로 가면)

1. PE_emulator 읽기 어댑터: `run.start`의 `run_id`를 모든 줄에, 핸들 `handle_id`를 raw로 채우기.
2. `derivations.py:69`: `parent_call_id`(글자) → `parent_seq`(정수). `adapters/cape_report.py`도.
3. `api.resolve` 파생 새로 만들기 (`GetProcAddress`·`LdrGetProcedureAddress(ForCaller)` api.call → `api.resolve`).
4. `result.py:111` `is_system_event`: phase를 보지 않고 `entered_from.kind == "system"`만.
5. `derivations.py:410`: "return 칸 없음"을 돌아오지 않음으로.
6. forwarder 별칭 2개 (`TpSetWait`·`TpWaitForWait`).
7. 인자표(win32metadata → JSON) 만들어 넘기기.
8. 엑셀 `event_schema_v1.xlsx`에 이 결정 반영.
