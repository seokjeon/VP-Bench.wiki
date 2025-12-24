## 목차
1. BigVul 데이터 셋 생성
2. LineVul 데이터 셋 생성
3. RealVul 데이터 셋 생성

## RealVul 데이터 셋에서 학습에 활용되는 부분

## BigVul 데이터 셋 생성
### 입력
cvedetails.com 웹 크롤링 // 5년 전 cvedetails.com 웹 사이트 기준으로 현재 버전과 html tag, id, class가 불일치 하여 활용 불가.
### 대안 입력
CVEProject/cvelistV5에서 json 파일 활용

### 처리
#### 1차 목표
get_commit_info.py를 실행할 수 있는 형식으로 파일 만들기

아래 csv headers에서 get_commit_info.py 실행에 필요한 칼럼만 추출하고, 그 칼럼만 cvelistV5에서 추출하기

,Unnamed: 0,Access Gained,Attack Origin,Authentication Required,Availability,CVE ID,CVE Page,CWE ID,Complexity,Confidentiality,Integrity,Known Exploits,Publish Date,Score,Summmary,Update Date,Vulnerability Classification,codeLink

#### 2차 목표
get_commit_info.py를 실행해서 commit_message,diff_message,diff_unified,project_before,project_after 추출

android_final.csv 결과물: 
,Unnamed: 0,Unnamed: 0.1,Access Gained,Attack Origin,Authentication Required,Availability,CVE ID,CVE Page,CWE ID,Complexity,Confidentiality,Integrity,Known Exploits,Publish Date,Score,Summmary,Update Date,Vulnerability Classification,codeLink,commit_message,diff_message,diff_unified,project_before,project_after

#### 
### 출력
[processed_func.csv 출처](https://drive.google.com/file/d/1-0VhnHBp9IGh90s2wCNjeCMuy70HPl8X/view?usp=sharing)
## LineVul 데이터 셋 생성
### 입력
[processed_func.csv 출처](https://drive.google.com/file/d/1-0VhnHBp9IGh90s2wCNjeCMuy70HPl8X/view?usp=sharing)
### 처리
출력 형식에 필요한 3가지 칼럼을 추가하는 스크립트가 부재 [근거](https://github.com/awsm-research/LineVul/issues/6#issuecomment-1854951681)


#### 대안 코드 
```python
def calculate_vulnerable_lines(self, vul_func_with_fix: str) -> tuple[str, list[str], list[int]]:
    lines = vul_func_with_fix.split('\n')
    vulnerable_lines = []
    vulnerable_lines_index = []
    processed_func = []
    is_flaw_line = False
    is_fix_line = False
    for index, line in enumerate(lines):
        if is_fix_line:
            is_fix_line = False
            continue
        if is_flaw_line:
            vulnerable_lines_index.append(len(processed_func))
            vulnerable_lines.append(line)
            is_flaw_line = False
        if line.startswith("//flaw_line_below:"):
            is_flaw_line = True
        elif line.startswith('//fix_flaw_line_below:'):
            is_fix_line = True
        elif not is_fix_line:
            processed_func.append(line)

    return '\n'.join(processed_func), vulnerable_lines, vulnerable_lines_index
```
[대안 코드 출처](https://github.com/awsm-research/LineVul/issues/6#issuecomment-1858613359)
### 출력
입력 + flaw_line, flaw_line_index, processed_func 

**요구 칼럼**
commit_id: 커밋 해시 (날짜 추출에 사용).
unique_id: 고유 식별자 (데이터 매핑 및 필터링). // 그냥 row_index인 듯
flaw_line_index: 취약 라인 인덱스 (vulnerable_line_numbers로 변환).
project: 프로젝트 이름 (프로젝트별 처리).
processed_func: 처리된 함수 코드 (파일 저장).

## RealVul 데이터 셋 생성
