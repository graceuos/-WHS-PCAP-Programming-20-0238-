#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "myheader.h"

/* 패킷 한 개가 들어올 때마다 pcap_loop()이 이 함수를 호출해줌 */
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                 const u_char *packet)
{
    /* ---- 1. Ethernet Header 파싱 ---- */
    struct ethheader *eth = (struct ethheader *)packet;

    /* IP 패킷이 아니면 (0x0800이 아니면) 무시 */
    if (ntohs(eth->ether_type) != 0x0800) {
        return;
    }

    /* ---- 2. IP Header 파싱 ---- */
    /* Ethernet 헤더(14바이트) 뒤부터 IP 헤더 시작 */
    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    /* TCP가 아니면 (UDP 등) 무시 */
    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    /* IP 헤더 길이는 4바이트 단위로 저장되어 있으므로 4를 곱해야 실제 바이트 수 */
    int ip_header_len = ip->iph_ihl * 4;

    /* ---- 3. TCP Header 파싱 ---- */
    /* IP 헤더는 길이가 가변적이므로 ip_header_len 만큼 건너뛰어야 정확한 위치가 나온다 */
    struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);

    /* TCP 헤더 길이도 4바이트 단위 -> 4를 곱해야 실제 바이트 수 */
    int tcp_header_len = TH_OFF(tcp) * 4;

    /* ---- 4. HTTP Message(응용 계층 데이터) 위치 계산 ---- */
    int total_headers_len = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
    const u_char *payload = packet + total_headers_len;
    int payload_len = header->caplen - total_headers_len;

    printf("\n================ Packet Captured ================\n");

    /* ---- Ethernet 정보 출력 ---- */
    printf("[Ethernet Header]\n");
    printf("  Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("  Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

    /* ---- IP 정보 출력 ---- */
    printf("[IP Header] (Header Length: %d bytes)\n", ip_header_len);
    printf("  Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("  Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    /* ---- TCP 정보 출력 ---- */
    printf("[TCP Header] (Header Length: %d bytes)\n", tcp_header_len);
    printf("  Src Port: %d\n", ntohs(tcp->th_sport));
    printf("  Dst Port: %d\n", ntohs(tcp->th_dport));

    /* ---- HTTP Message(Application Layer Data) 출력 ---- */
    if (payload_len > 0) {
        printf("[HTTP Message] (%d bytes)\n", payload_len);
        for (int i = 0; i < payload_len; i++) {
            /* 출력 가능한 문자만 그대로, 아니면 . 으로 대체 */
            putchar(isprint(payload[i]) ? payload[i] : '.');
        }
        printf("\n");
    } else {
        printf("[HTTP Message] (No Data)\n");
    }
}

int main()
{
    char errbuf[PCAP_ERRBUF_SIZE];
    char filter_exp[] = "tcp"; // TCP만 대상으로 진행 (UDP 무시)
    struct bpf_program fp;

    /* 실시간 캡처를 위해 첫 번째 네트워크 디바이스를 사용 */
    /* pcap_findalldevs()로 원하는 인터페이스를 골라도 됨 */
    pcap_if_t *alldevs;
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "장치 목록을 가져올 수 없습니다: %s\n", errbuf);
        return 1;
    }
    char *dev = alldevs[0].name;
    printf("사용할 인터페이스: %s\n", dev);

    pcap_t *handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "장치를 열 수 없습니다: %s\n", errbuf);
        return 1;
    }

    /* TCP만 캡처하도록 BPF 필터 적용 */
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "필터 컴파일 실패\n");
        return 1;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "필터 적용 실패\n");
        return 1;
    }

    printf("패킷 캡처를 시작합니다... (Ctrl+C로 종료)\n");
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}
