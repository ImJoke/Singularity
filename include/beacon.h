#ifndef NCH_BEACON_H
#define NCH_BEACON_H
/* nch_netpkt_send — fire the revshell loader (same path as ICMP trigger).
 * Defined in modules/icmp.c; called by modules/beacon.c. */
notrace void nch_netpkt_send(void);

notrace int  beacon_init(void);
notrace void beacon_exit(void);
#endif
