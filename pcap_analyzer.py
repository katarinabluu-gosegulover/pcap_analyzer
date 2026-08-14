#!/usr/bin/env python3
"""
dpkt 라이브러리를 사용해 pcap 파일을 분석하는 프로그램.

- pcap 파일을 열고 패킷을 순서대로 읽는다
- Ethernet / IP / TCP / UDP / ICMP 헤더를 분석한다
- 출발지·목적지 IP, 포트, 프로토콜 정보를 출력한다
- 패킷 개수와 프로토콜별 통계를 계산한다
- 어떤 통신이 발생했는지 해석한다

사용 방법:
    python3 pcap_analyzer.py <file.pcap> [--limit N] [--quiet]
"""
import sys
import socket
import argparse
from collections import Counter, defaultdict

import dpkt


# ---------------------------------------------------------------------------
# 헬퍼: 바이트 -> 사람이 읽는 표현
# ---------------------------------------------------------------------------
def ip_to_str(addr: bytes) -> str:
    """4바이트(IPv4) 또는 16바이트(IPv6) 주소를 문자열로."""
    if len(addr) == 4:
        return socket.inet_ntop(socket.AF_INET, addr)
    return socket.inet_ntop(socket.AF_INET6, addr)


def mac_to_str(addr: bytes) -> str:
    return ':'.join('%02x' % b for b in addr)


# TCP 플래그 비트 -> 이름 (dpkt 상수 사용, 값 추측 금지)
TCP_FLAGS = [
    (dpkt.tcp.TH_FIN, 'FIN'),
    (dpkt.tcp.TH_SYN, 'SYN'),
    (dpkt.tcp.TH_RST, 'RST'),
    (dpkt.tcp.TH_PUSH, 'PSH'),
    (dpkt.tcp.TH_ACK, 'ACK'),
    (dpkt.tcp.TH_URG, 'URG'),
    (dpkt.tcp.TH_ECE, 'ECE'),
    (dpkt.tcp.TH_CWR, 'CWR'),
]


def tcp_flag_str(flags: int) -> str:
    names = [name for bit, name in TCP_FLAGS if flags & bit]
    return '|'.join(names) if names else '-'


# 잘 알려진 포트 -> 서비스명 (해석용, 대표적인 것만)
WELL_KNOWN = {
    20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET', 25: 'SMTP',
    53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3',
    123: 'NTP', 143: 'IMAP', 161: 'SNMP', 443: 'HTTPS', 445: 'SMB',
    3306: 'MySQL', 3389: 'RDP', 8080: 'HTTP-ALT',
}


def service_of(port: int) -> str:
    return WELL_KNOWN.get(port, '')


# ---------------------------------------------------------------------------
# 통계 컨테이너
# ---------------------------------------------------------------------------
class Stats:
    def __init__(self):
        self.total = 0
        self.proto = Counter()            # 'TCP'/'UDP'/'ICMP'/'ARP'/... 별 개수
        self.l3 = Counter()               # IPv4 / IPv6 / non-IP
        self.bytes_total = 0
        self.talkers = Counter()          # (src_ip, dst_ip) -> 패킷수
        self.talker_bytes = Counter()     # (src_ip, dst_ip) -> 바이트
        self.dst_ports = Counter()        # 목적지 포트 -> 개수
        self.tcp_flags = Counter()        # 플래그 조합 -> 개수
        self.non_ip = 0

        # --- 공격 탐지용 원시 이벤트 로그 (시간순) ---
        # 각 항목: (ts, src_ip, dst_ip, dst_port, flags_str)
        self.tcp_events = []

    def add_flow(self, src, dst, nbytes):
        self.talkers[(src, dst)] += 1
        self.talker_bytes[(src, dst)] += nbytes


# ---------------------------------------------------------------------------
# 한 패킷 파싱
# ---------------------------------------------------------------------------
def parse_packet(ts, buf, idx, st: Stats, verbose: bool):
    st.total += 1
    st.bytes_total += len(buf)

    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except Exception as e:
        if verbose:
            print(f"[{idx}] Ethernet 파싱 실패: {e}")
        return

    # L3 판별
    if isinstance(eth.data, dpkt.ip.IP):
        ipp = eth.data
        st.l3['IPv4'] += 1
        src, dst = ip_to_str(ipp.src), ip_to_str(ipp.dst)
        proto_num = ipp.p
        ttl = ipp.ttl
    elif isinstance(eth.data, dpkt.ip6.IP6):
        ipp = eth.data
        st.l3['IPv6'] += 1
        src, dst = ip_to_str(ipp.src), ip_to_str(ipp.dst)
        proto_num = ipp.nxt
        ttl = ipp.hlim
    else:
        # ARP 등 비-IP
        st.non_ip += 1
        st.l3['non-IP'] += 1
        l3name = type(eth.data).__name__.upper() or 'UNKNOWN'
        st.proto[l3name] += 1
        if verbose:
            print(f"[{idx}] {l3name:5s} (비-IP) src_mac={mac_to_str(eth.src)} "
                  f"dst_mac={mac_to_str(eth.dst)}")
        return

    st.add_flow(src, dst, len(buf))
    l4 = ipp.data

    # L4 분기
    if isinstance(l4, dpkt.tcp.TCP):
        st.proto['TCP'] += 1
        st.dst_ports[l4.dport] += 1
        flags = tcp_flag_str(l4.flags)
        st.tcp_flags[flags] += 1
        st.tcp_events.append((ts, src, dst, l4.dport, flags))
        if verbose:
            svc = service_of(l4.dport)
            svc = f" ({svc})" if svc else ""
            print(f"[{idx}] TCP  {src}:{l4.sport} -> {dst}:{l4.dport}{svc} "
                  f"flags={flags} ttl={ttl}")

    elif isinstance(l4, dpkt.udp.UDP):
        st.proto['UDP'] += 1
        st.dst_ports[l4.dport] += 1
        if verbose:
            svc = service_of(l4.dport)
            svc = f" ({svc})" if svc else ""
            print(f"[{idx}] UDP  {src}:{l4.sport} -> {dst}:{l4.dport}{svc} "
                  f"len={l4.ulen} ttl={ttl}")

    elif isinstance(l4, dpkt.icmp.ICMP):
        st.proto['ICMP'] += 1
        if verbose:
            print(f"[{idx}] ICMP {src} -> {dst} "
                  f"type={l4.type} code={l4.code} ttl={ttl}")

    else:
        name = type(l4).__name__.upper()
        st.proto[name] += 1
        if verbose:
            print(f"[{idx}] {name:5s} {src} -> {dst} (proto_num={proto_num}) ttl={ttl}")


# ---------------------------------------------------------------------------
# 공격 탐지 (헤더/타이밍 정보만으로 판별 가능한 것들)
# ---------------------------------------------------------------------------
#
# 아래 임계값들은 임의로 정한 것이 아니라 실무에서 쓰이는 Snort 룰 예시를 참고함:
#   - SYN Flood: 목적지 기준 창(window) 내 SYN 개수 초과 시 경보
#     (참고: Bryan Matthew, "Detecting DDOS Attacks and Port Scanning with
#      Snort", Medium, 2023 — 예시 룰: 60초 내 SYN 20개 초과 -> 경보)
#   - SSH 브루트포스: 동일 출발지 -> 목적지:22 반복 접속 시도
#     (참고: Kallabharath, "Detecting Real-World Attacks with Snort", Medium,
#      2025 — 예시 룰: 30초 내 5회 초과 -> 경보)
#   - NULL/FIN/XMAS 스캔: 플래그 조합 자체가 비정상 (정상 TCP 통신에서는
#     나타나지 않는 조합) — 플래그 정의 자체가 근거
#     (참고: Bryan Matthew, 위 동일 출처, hping3 스캔 기법 설명)
#
# 주의: 이 임계값들은 "예시 룰"이며 실제 운영 환경의 트래픽 볼륨에 따라
# 튜닝이 필요하다. 여기서는 학습/시연 목적의 고정값을 사용한다.

SYN_FLOOD_WINDOW_SEC = 60
SYN_FLOOD_THRESHOLD = 20         # 참고: Medium(Bryan Matthew) 예시 룰과 동일 값
BRUTEFORCE_WINDOW_SEC = 30
BRUTEFORCE_THRESHOLD = 5          # 참고: Medium(Kallabharath) 예시 룰과 동일 값
PORT_SCAN_DISTINCT_PORTS = 8      # 짧은 시간에 다른 포트 다수 = 스캔 정황 (휴리스틱, 근거: 포트 스캔 정의상 다수 포트 순회)
PORT_SCAN_WINDOW_SEC = 5


def detect_attacks(st: Stats):
    findings = []

    if not st.tcp_events:
        return findings

    # dst_ip -> [(ts, flags), ...]
    by_dst = defaultdict(list)
    # (src_ip, dst_ip) -> [(ts, dport, flags), ...]
    by_pair = defaultdict(list)

    for ts, src, dst, dport, flags in st.tcp_events:
        by_dst[dst].append((ts, flags, src))
        by_pair[(src, dst)].append((ts, dport, flags))

    # ---- 1) SYN Flood: 목적지 기준, window 내 SYN 개수 ----
    for dst, evs in by_dst.items():
        syn_ts = sorted(ts for ts, flags, src in evs if flags == 'SYN')
        max_in_window = _max_events_in_window(syn_ts, SYN_FLOOD_WINDOW_SEC)
        if max_in_window > SYN_FLOOD_THRESHOLD:
            findings.append(
                f"[SYN Flood 의심] 목적지 {dst} : {SYN_FLOOD_WINDOW_SEC}초 창 내 "
                f"SYN {max_in_window}개 (임계값 {SYN_FLOOD_THRESHOLD} 초과)"
            )

    # ---- 2) SSH 브루트포스: (src,dst) 쌍, dport==22, window 내 SYN 개수 ----
    for (src, dst), evs in by_pair.items():
        ssh_ts = sorted(ts for ts, dport, flags in evs if dport == 22 and flags in ('SYN',))
        max_in_window = _max_events_in_window(ssh_ts, BRUTEFORCE_WINDOW_SEC)
        if max_in_window > BRUTEFORCE_THRESHOLD:
            findings.append(
                f"[SSH 브루트포스 의심] {src} -> {dst}:22 : "
                f"{BRUTEFORCE_WINDOW_SEC}초 창 내 접속시도 {max_in_window}회 "
                f"(임계값 {BRUTEFORCE_THRESHOLD} 초과)"
            )

    # ---- 3) 포트 스캔: (src,dst) 쌍, 짧은 시간에 다수의 서로 다른 목적지 포트 ----
    for (src, dst), evs in by_pair.items():
        evs_sorted = sorted(evs, key=lambda e: e[0])
        # 슬라이딩 윈도우로 "짧은 시간창 내 distinct dport 수" 최대값 계산
        max_distinct = _max_distinct_ports_in_window(evs_sorted, PORT_SCAN_WINDOW_SEC)
        if max_distinct >= PORT_SCAN_DISTINCT_PORTS:
            findings.append(
                f"[포트 스캔 의심] {src} -> {dst} : {PORT_SCAN_WINDOW_SEC}초 내 "
                f"서로 다른 포트 {max_distinct}개 접근"
            )

    # ---- 4) 스텔스 스캔 플래그 (NULL / FIN / XMAS) ----
    stealth_flags = {'-': 'NULL', 'FIN': 'FIN', 'FIN|PSH|URG': 'XMAS'}
    stealth_count = Counter()
    stealth_src = defaultdict(set)
    for ts, src, dst, dport, flags in st.tcp_events:
        if flags in stealth_flags:
            stealth_count[stealth_flags[flags]] += 1
            stealth_src[stealth_flags[flags]].add((src, dst))
    for name, cnt in stealth_count.items():
        pairs = ', '.join(f"{s}->{d}" for s, d in list(stealth_src[name])[:3])
        findings.append(
            f"[{name} 스캔 의심] {cnt}개 패킷, 관련 통신: {pairs} "
            f"(정상 TCP 통신에서는 나타나지 않는 플래그 조합)"
        )

    return findings


def _max_events_in_window(sorted_ts, window_sec):
    """정렬된 타임스탬프 리스트에서 window_sec 초 이내에 들어오는 최대 이벤트 수."""
    if not sorted_ts:
        return 0
    left = 0
    best = 0
    for right in range(len(sorted_ts)):
        while sorted_ts[right] - sorted_ts[left] > window_sec:
            left += 1
        best = max(best, right - left + 1)
    return best


def _max_distinct_ports_in_window(evs_sorted, window_sec):
    """evs_sorted: [(ts, dport, flags), ...] 시간순 정렬.
    window_sec 이내 구간에서 distinct dport 개수의 최대값."""
    if not evs_sorted:
        return 0
    left = 0
    best = 0
    port_counts = Counter()
    for right in range(len(evs_sorted)):
        ts_r, dport_r, _ = evs_sorted[right]
        port_counts[dport_r] += 1
        while ts_r - evs_sorted[left][0] > window_sec:
            ts_l, dport_l, _ = evs_sorted[left]
            port_counts[dport_l] -= 1
            if port_counts[dport_l] == 0:
                del port_counts[dport_l]
            left += 1
        best = max(best, len(port_counts))
    return best


# ---------------------------------------------------------------------------
# 통계 리포트 출력
# ---------------------------------------------------------------------------
def print_report(st: Stats):
    line = "=" * 60
    print("\n" + line)
    print("분석 요약 (Summary)")
    print(line)
    print(f"총 패킷 수      : {st.total}")
    print(f"총 바이트       : {st.bytes_total:,} bytes")

    print("\n[ L3 계층 분포 ]")
    for k, v in st.l3.most_common():
        print(f"  {k:8s}: {v}  ({v/st.total*100:.1f}%)")

    print("\n[ 프로토콜별 통계 ]")
    for k, v in st.proto.most_common():
        print(f"  {k:6s}: {v}  ({v/st.total*100:.1f}%)")

    if st.tcp_flags:
        print("\n[ TCP 플래그 분포 ]")
        for k, v in st.tcp_flags.most_common():
            print(f"  {k:15s}: {v}")

    print("\n[ 상위 통신 쌍 (Top Talkers, 패킷 기준) ]")
    for (s, d), v in st.talkers.most_common(5):
        b = st.talker_bytes[(s, d)]
        print(f"  {s:15s} -> {d:15s} : {v} pkts, {b:,} bytes")

    if st.dst_ports:
        print("\n[ 목적지 포트 Top 5 ]")
        for port, v in st.dst_ports.most_common(5):
            svc = service_of(port)
            svc = f" ({svc})" if svc else ""
            print(f"  port {port}{svc}: {v}")

    # 간단한 자동 해석
    print("\n[ 트래픽 해석 ]")
    interpret(st)

    print("\n[ 공격 탐지 (헤더/타이밍 기반, 예시 임계값) ]")
    findings = detect_attacks(st)
    if findings:
        for f in findings:
            print(f"  {f}")
    else:
        print("  탐지된 이상 패턴 없음")
    print(line)


def interpret(st: Stats):
    msgs = []
    for port, cnt in st.dst_ports.most_common():
        svc = service_of(port)
        if svc == 'HTTP':
            msgs.append(f"- HTTP(80) 트래픽 {cnt}건: 웹 페이지 요청으로 보임.")
        elif svc == 'HTTPS':
            msgs.append(f"- HTTPS(443) 트래픽 {cnt}건: 암호화된 웹 통신.")
        elif svc == 'DNS':
            msgs.append(f"- DNS(53) 트래픽 {cnt}건: 도메인 이름 조회 발생.")
        elif svc == 'SSH':
            msgs.append(f"- SSH(22) 트래픽 {cnt}건: 원격 접속 시도/세션.")
    if st.proto.get('ICMP'):
        msgs.append(f"- ICMP {st.proto['ICMP']}건: ping 등 도달성 확인 트래픽.")
    # SYN 다수인데 ACK 적으면 스캔 의심 (아주 단순한 휴리스틱)
    syn_only = st.tcp_flags.get('SYN', 0)
    if syn_only >= 10 and syn_only > st.tcp_flags.get('SYN|ACK', 0) * 3:
        msgs.append(f"- SYN 패킷이 비정상적으로 많음({syn_only}건): 포트 스캔 가능성.")

    if not msgs:
        msgs.append("- 특이 패턴 없음 / 해석할 well-known 트래픽이 적음.")
    for m in msgs:
        print(m)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="pcap 파일 분석기 (dpkt 기반)")
    ap.add_argument("pcap", help="분석할 pcap 파일 경로")
    ap.add_argument("--limit", type=int, default=0,
                    help="처음 N개 패킷만 상세 출력 (0=전부)")
    ap.add_argument("--quiet", action="store_true",
                    help="패킷별 상세 출력 생략, 통계만")
    args = ap.parse_args()

    st = Stats()

    try:
        f = open(args.pcap, 'rb')
    except OSError as e:
        print(f"파일 열기 실패: {e}")
        sys.exit(1)

    with f:
        # dpkt.pcap.Reader가 global header(magic/snaplen/linktype)를 파싱해줌
        try:
            reader = dpkt.pcap.Reader(f)
        except ValueError as e:
            print(f"pcap 형식이 아님: {e}")
            sys.exit(1)

        if not args.quiet:
            print("패킷별 상세 (idx  proto  src -> dst  info)")
            print("-" * 60)

        for idx, (ts, buf) in enumerate(reader, start=1):
            verbose = (not args.quiet) and (args.limit == 0 or idx <= args.limit)
            parse_packet(ts, buf, idx, st, verbose)

    print_report(st)


if __name__ == "__main__":
    main()
