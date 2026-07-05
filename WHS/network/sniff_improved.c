#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                              const u_char *packet)
{
  struct ethheader *eth = (struct ethheader *)packet;
  printf("[Ethernet Header]\n");
  printf("src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", 
    eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
    eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
  printf("dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
    eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
    eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

  if (ntohs(eth->ether_type) == 0x0800) { // 0x0800 is IP type
    struct ipheader * ip = (struct ipheader *)
                           (packet + sizeof(struct ethheader)); 
    
    int ip_header_len = ip->iph_ihl * 4;
    
    printf("[IP Header]\n");
    printf("src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("dst IP: %s\n", inet_ntoa(ip->iph_destip));  

    /* determine protocol */
    if(ip->iph_protocol != IPPROTO_TCP) return;
    struct tcpheader *tcp = (struct tcpheader *)
                            (packet + sizeof(struct ethheader) + ip_header_len);
    
    int tcp_header_len = TH_OFF(tcp) * 4;
    
    printf("[TCP Header]\n");
    printf("src Port: %d\n", ntohs(tcp->tcp_sport));
    printf("dst Port: %d\n", ntohs(tcp->tcp_dport));
    
    int ip_total_len = ntohs(ip->iph_len);
    int message_len = ip_total_len - ip_header_len - tcp_header_len;

    const u_char *message = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    printf("[HTTP Message]\n");

    if (message_len > 0) {
      for (int i = 0; i < message_len; i++) {
        printf("%c", message[i]);
      }
      printf("\n");
    } else { 
        printf("No HTTP Message\n");
    }
  }
}

int main()
{
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct bpf_program fp;
  char filter_exp[] = "tcp";
  bpf_u_int32 net;

  // Step 1: Open live pcap session on NIC with name enp0s3
  handle = pcap_open_live("enp0s3", BUFSIZ, 1, 1000, errbuf);

  // Step 2: Compile filter_exp into BPF psuedo-code
  pcap_compile(handle, &fp, filter_exp, 0, net);
  if (pcap_setfilter(handle, &fp) !=0) {
      pcap_perror(handle, "Error:");
      exit(EXIT_FAILURE);
  }

  // Step 3: Capture packets
  pcap_loop(handle, -1, got_packet, NULL);

  pcap_close(handle);   //Close the handle
  return 0;
}


