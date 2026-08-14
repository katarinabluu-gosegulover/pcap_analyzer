# pcap_analyzer

dpkt 라이브러리를 사용해 pcap 파일을 분석하는 Python 프로그램.  
Ethernet / IP / TCP / UDP / ICMP 헤더를 파싱하고, 프로토콜별 통계와 트래픽 해석 결과를 출력한다.

---

## 기능

- pcap 파일을 열고 패킷을 순서대로 읽기
- Ethernet / IP / TCP / UDP / ICMP 헤더 파싱
- 출발지·목적지 IP, 포트 번호, 프로토콜 정보 출력
- 패킷 개수 및 프로토콜별 통계 계산
- Top Talkers (IP쌍별 트래픽량) 집계
- 트래픽 자동 해석 (HTTP/HTTPS/DNS/ICMP 등)

---

## 설치

```bash
pip install dpkt
```

---

## 사용 방법

```bash
# 기본 실행 (패킷별 상세 출력 + 통계 + 해석)
python pcap_analyzer.py sample.pcap

# 통계/해석만 출력 (패킷별 상세 생략)
python pcap_analyzer.py sample.pcap --quiet

# 앞 N개 패킷만 상세 출력
python pcap_analyzer.py sample.pcap --limit 20
```

---

## 출력 예시

```
패킷별 상세 (idx  proto  src -> dst  info)
------------------------------------------------------------
[1]  TCP  192.168.0.10:49000 -> 93.184.216.34:80 (HTTP)  flags=SYN ttl=64
[2]  TCP  192.168.0.10:49001 -> 93.184.216.34:80 (HTTP)  flags=ACK ttl=64
[11] UDP  192.168.0.10:53000 -> 8.8.8.8:53 (DNS)  len=28 ttl=64
[14] ICMP 192.168.0.10 -> 1.1.1.1  type=8 code=0 ttl=64

============================================================
분석 요약 (Summary)
============================================================
총 패킷 수      : 15
총 바이트       : 834 bytes

[ 프로토콜별 통계 ]
  TCP   : 10  (66.7%)
  UDP   : 3   (20.0%)
  ICMP  : 2   (13.3%)

[ 상위 통신 쌍 (Top Talkers) ]
  192.168.0.10 -> 93.184.216.34 : 6 pkts, 324 bytes
  192.168.0.10 -> 8.8.8.8       : 3 pkts, 186 bytes

[ 트래픽 해석 ]
- HTTP(80) 트래픽 6건: 웹 페이지 요청으로 보임.
- DNS(53) 트래픽 3건: 도메인 이름 조회 발생.
- ICMP 2건: ping 등 도달성 확인 트래픽.
============================================================
```

---

## 파일 구성

| 파일 | 설명 |
|------|------|
| `pcap_analyzer.py` | 분석기 본체 |
| `make_sample.py` | 정상 트래픽 테스트용 pcap 생성기 |
| `make_attack_pcap.py` | 공격 패턴 테스트용 pcap 생성기 |
| `sample.pcap` | 정상 트래픽 샘플 (HTTP/HTTPS/DNS/ICMP) |
| `attack_sample.pcap` | 공격 패턴 샘플 (포트스캔/SYN Flood/브루트포스) |

---

## 테스트용 샘플 pcap 생성

```bash
# 정상 트래픽 샘플 생성 (HTTP/HTTPS/DNS/ICMP 15패킷)
python make_sample.py

# 공격 패턴 샘플 생성 (포트스캔/SYN Flood/SSH 브루트포스/스텔스스캔)
python make_attack_pcap.py
```

---

## 사용 라이브러리

- [dpkt](https://github.com/kbandla/dpkt) — pcap 파싱 및 프로토콜 헤더 디코딩

---

## 참고

- 실제 악성 트래픽이 담긴 pcap을 분석할 때는 **격리된 환경(VM 등)**에서 사용할 것
- pcap 파일 자체는 안전하지만, 파일 내에서 추출되는 실행파일은 절대 실행하지 않을 것
