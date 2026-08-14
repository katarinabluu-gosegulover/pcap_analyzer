"""테스트용 pcap 생성 - dpkt로 다양한 프로토콜 패킷을 만들어 저장"""
import dpkt, socket, time, random

def mac(s): return bytes.fromhex(s.replace(':',''))
def ip(s): return socket.inet_aton(s)

writer_packets = []

def eth_ip(src_ip, dst_ip, l4, proto):
    ipp = dpkt.ip.IP(src=ip(src_ip), dst=ip(dst_ip), p=proto, data=l4)
    ipp.len = len(ipp)
    eth = dpkt.ethernet.Ethernet(
        src=mac('aa:bb:cc:00:00:01'), dst=mac('aa:bb:cc:00:00:02'),
        type=dpkt.ethernet.ETH_TYPE_IP, data=ipp)
    return bytes(eth)

# --- TCP: 웹 요청처럼 보이는 세션 (192.168.0.10 -> 93.184.216.34:80) ---
for i in range(6):
    tcp = dpkt.tcp.TCP(sport=49000+i, dport=80, flags=dpkt.tcp.TH_SYN if i==0 else dpkt.tcp.TH_ACK)
    writer_packets.append(eth_ip('192.168.0.10','93.184.216.34', tcp, dpkt.ip.IP_PROTO_TCP))

# --- TCP: HTTPS ---
for i in range(4):
    tcp = dpkt.tcp.TCP(sport=50000+i, dport=443, flags=dpkt.tcp.TH_ACK)
    writer_packets.append(eth_ip('192.168.0.10','142.250.66.68', tcp, dpkt.ip.IP_PROTO_TCP))

# --- UDP: DNS 조회 (192.168.0.10 -> 8.8.8.8:53) ---
for i in range(3):
    udp = dpkt.udp.UDP(sport=53000+i, dport=53, data=b'\x00'*20)
    udp.ulen = len(udp)
    writer_packets.append(eth_ip('192.168.0.10','8.8.8.8', udp, dpkt.ip.IP_PROTO_UDP))

# --- ICMP: ping (192.168.0.10 -> 1.1.1.1) ---
for i in range(2):
    echo = dpkt.icmp.ICMP.Echo(id=1, seq=i, data=b'ping-payload')
    icmp = dpkt.icmp.ICMP(type=dpkt.icmp.ICMP_ECHO, data=echo)
    writer_packets.append(eth_ip('192.168.0.10','1.1.1.1', icmp, dpkt.ip.IP_PROTO_ICMP))

# 저장
with open('sample.pcap','wb') as f:
    w = dpkt.pcap.Writer(f)
    t0 = time.time()
    for i, pkt in enumerate(writer_packets):
        w.writepkt(pkt, ts=t0 + i*0.01)
    w.close()

print(f"생성 완료: {len(writer_packets)} packets -> sample.pcap")
