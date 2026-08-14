"""
공격 패턴이 섞인 합성 pcap 생성.
Snort/Suricata 계열 IDS가 실제로 탐지 대상으로 삼는 패턴을 재현한다:
  - TCP SYN 포트 스캔 (단일 src -> 다수 dst port, 응답 없음)
  - TCP NULL / FIN / XMAS 스캔 (스텔스 스캔 플래그 조합)
  - SYN Flood (단시간에 다수 SYN, 목적지 고정)
  - SSH 브루트포스 (동일 src -> dst:22 반복 접속 시도)
  - 정상 트래픽 (HTTP/HTTPS/DNS) - 배경 노이즈

참고: 플래그 조합 근거
  - NULL scan  : 모든 TCP 플래그 = 0
  - FIN scan   : FIN만 설정
  - XMAS scan  : FIN + PSH + URG 설정
  (Bryan Matthew, "Detecting DDOS Attacks and Port Scanning with Snort", Medium 2023)
"""
import dpkt, socket, time

def ip(s): return socket.inet_aton(s)
def mac(s): return bytes.fromhex(s.replace(':', ''))

SRC_MAC = mac('aa:bb:cc:00:00:01')
DST_MAC = mac('aa:bb:cc:00:00:02')

packets = []  # (timestamp, raw_bytes)

def add(t, src_ip, dst_ip, l4, proto):
    ipp = dpkt.ip.IP(src=ip(src_ip), dst=ip(dst_ip), p=proto, data=l4)
    ipp.len = len(ipp)
    eth = dpkt.ethernet.Ethernet(src=SRC_MAC, dst=DST_MAC,
                                  type=dpkt.ethernet.ETH_TYPE_IP, data=ipp)
    packets.append((t, bytes(eth)))

t = time.time()

# ---------------------------------------------------------------
# 1) 정상 트래픽 (배경 노이즈) - HTTP, HTTPS, DNS
# ---------------------------------------------------------------
for i in range(5):
    tcp = dpkt.tcp.TCP(sport=49000+i, dport=80, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK if i > 0 else dpkt.tcp.TH_SYN)
    add(t, '192.168.0.10', '93.184.216.34', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.05

for i in range(3):
    udp = dpkt.udp.UDP(sport=53000+i, dport=53, data=b'\x00'*20)
    udp.ulen = len(udp)
    add(t, '192.168.0.10', '8.8.8.8', udp, dpkt.ip.IP_PROTO_UDP)
    t += 0.05

# ---------------------------------------------------------------
# 2) TCP SYN 포트 스캔: 공격자 10.0.0.66 -> 피해자 192.168.0.50
#    포트를 순차적으로 훑음, 응답(SYN/ACK, RST) 없음 = 전형적 SYN 스캔
# ---------------------------------------------------------------
scan_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080, 8443]
for p in scan_ports:
    tcp = dpkt.tcp.TCP(sport=40000, dport=p, flags=dpkt.tcp.TH_SYN)
    add(t, '10.0.0.66', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.01  # 아주 빠른 간격 -> 스캔 특징

# ---------------------------------------------------------------
# 3) NULL 스캔 (플래그 전부 0)
# ---------------------------------------------------------------
for p in [22, 80, 443]:
    tcp = dpkt.tcp.TCP(sport=40001, dport=p, flags=0)
    add(t, '10.0.0.66', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.01

# ---------------------------------------------------------------
# 4) FIN 스캔
# ---------------------------------------------------------------
for p in [22, 80, 443]:
    tcp = dpkt.tcp.TCP(sport=40002, dport=p, flags=dpkt.tcp.TH_FIN)
    add(t, '10.0.0.66', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.01

# ---------------------------------------------------------------
# 5) XMAS 스캔 (FIN+PSH+URG)
# ---------------------------------------------------------------
xmas_flags = dpkt.tcp.TH_FIN | dpkt.tcp.TH_PUSH | dpkt.tcp.TH_URG
for p in [22, 80, 443]:
    tcp = dpkt.tcp.TCP(sport=40003, dport=p, flags=xmas_flags)
    add(t, '10.0.0.66', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.01

# ---------------------------------------------------------------
# 6) SYN Flood: 공격자 -> 피해자:80, 짧은 시간에 다수 SYN
#    (Snort 실무 룰: 60초 내 목적지 기준 SYN 20개 초과 시 경보 - Medium/Bryan Matthew)
# ---------------------------------------------------------------
flood_start = t
for i in range(30):
    tcp = dpkt.tcp.TCP(sport=41000+i, dport=80, flags=dpkt.tcp.TH_SYN)
    add(t, '203.0.113.9', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 0.5 / 30  # 30개를 0.5초 안에 -> flood

# ---------------------------------------------------------------
# 7) SSH 브루트포스: 동일 src -> dst:22 반복 접속 시도
#    (Snort 실무 룰: 30초 내 5회 초과 시 경보 - Medium/Kallabharath)
# ---------------------------------------------------------------
for i in range(8):
    tcp = dpkt.tcp.TCP(sport=42000+i, dport=22, flags=dpkt.tcp.TH_SYN)
    add(t, '198.51.100.23', '192.168.0.50', tcp, dpkt.ip.IP_PROTO_TCP)
    t += 2.0  # 2초 간격으로 8회 -> 16초 안에 8회 시도

# ---------------------------------------------------------------
# 저장 (타임스탬프 순서 유지 - 실제로도 이미 순차적으로 만듦)
# ---------------------------------------------------------------
with open('attack_sample.pcap', 'wb') as f:
    w = dpkt.pcap.Writer(f)
    for ts, buf in packets:
        w.writepkt(buf, ts=ts)
    w.close()

print(f"생성 완료: {len(packets)} packets -> attack_sample.pcap")
