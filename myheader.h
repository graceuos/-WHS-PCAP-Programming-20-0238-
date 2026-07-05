#ifndef MYHEADER_H
#define MYHEADER_H

#include <stdint.h>

/* ---------- Ethernet Header (14 bytes, 고정 길이) ---------- */
struct ethheader {
    u_char ether_dhost[6]; // destination MAC
    u_char ether_shost[6]; // source MAC
    u_short ether_type;    // 다음 프로토콜 (IP = 0x0800)
};

/* ---------- IP Header (가변 길이: 20~60 bytes) ---------- */
struct ipheader {
    unsigned char      iph_ihl:4,     // IP Header Length (4바이트 단위!)
                        iph_ver:4;    // IP Version
    unsigned char      iph_tos;       // Type of Service
    unsigned short int  iph_len;      // IP Packet 전체 길이
    unsigned short int  iph_ident;    // Identification
    unsigned short int  iph_flag:3,   // Fragmentation Flags
                        iph_offset:13;// Fragmentation Offset
    unsigned char      iph_ttl;       // Time to Live
    unsigned char      iph_protocol;  // 상위 프로토콜 (TCP = 6, UDP = 17)
    unsigned short int  iph_chksum;   // Checksum
    struct in_addr      iph_sourceip; // Source IP address
    struct in_addr      iph_destip;   // Destination IP address
};

/* ---------- TCP Header (가변 길이: 20~60 bytes) ---------- */
struct tcpheader {
    unsigned short int th_sport; // Source Port
    unsigned short int th_dport; // Destination Port
    unsigned int th_seq;         // Sequence Number
    unsigned int th_ack;         // Acknowledgement Number
    unsigned char th_offx2;      // 상위 4비트 = Data Offset (4바이트 단위!)
    unsigned char th_flags;      // Flags
    unsigned short int th_win;   // Window
    unsigned short int th_sum;   // Checksum
    unsigned short int th_urp;   // Urgent Pointer
};

/* Data Offset은 th_offx2의 상위 4비트를 4비트 우측 shift 해서 얻는다 */
#define TH_OFF(th) (((th)->th_offx2 & 0xf0) >> 4)

#endif
