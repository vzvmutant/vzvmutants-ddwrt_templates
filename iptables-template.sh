#!/bin/sh

### Modular iptables/ip6tables Firewall for DD-WRT ### ### Template version — user fills in their own values ###
# Designed for use with external /opt and /jffs2
# Wait for /opt to be available

i=0

while [ ! -d /opt ] && [ $i -lt 30 ]; do

sleep 1

i=$((i+1))

done

### Flush existing rules ###

iptables -F

iptables -t nat -F

iptables -t mangle -F

iptables -X

ip6tables -F

ip6tables -X

### Default policies ###

iptables -P INPUT DROP

iptables -P FORWARD DROP

iptables -P OUTPUT ACCEPT

ip6tables -P INPUT DROP

ip6tables -P FORWARD DROP

ip6tables -P OUTPUT ACCEPT

# === Noise filter (example ranges) ===

# Replace with scanner/telescope networks you want to suppress iptables -N NOISE_DROP

iptables -A NOISE_DROP -s -j DROP iptables -A NOISE_DROP -s -j DROP iptables -I INPUT -j NOISE_DROP

iptables -I FORWARD -j NOISE_DROP

### IP sets ###

ipset create badactors hash:ip maxelem 10000 -exist

ipset create benign_teardown hash:net -exist

### Base allowances ###

# Loopback

iptables -A INPUT -i lo -j ACCEPT

iptables -A OUTPUT -o lo -j ACCEPT

ip6tables -A INPUT -i lo -j ACCEPT

# Established/related

iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Drop invalid packets

iptables -A INPUT -m state --state INVALID -j DROP

ip6tables -A INPUT -m state --state INVALID -j DROP

### Suppress IGMP (protocol 2) ###

iptables -A INPUT -p 2 -j DROP

iptables -A FORWARD -p 2 -j DROP

### IP set handling ###

iptables -A INPUT -m set --match-set badactors src \

-m limit --limit 1/min -j LOG --log-prefix "IPSET DROP: " --log-level 4 iptables -A INPUT -m set --match-set badactors src -j DROP

### LAN → Router (management, DNS, DHCP) ###

# LAN bridge: adjust interface name if different

iptables -A INPUT -i br0 -p udp --dport 67:68 -j ACCEPT # DHCP iptables -A INPUT -i br0 -p udp --dport 53 -j ACCEPT # DNS iptables -A INPUT -i br0 -p tcp --dport 53 -j ACCEPT

iptables -A INPUT -i br0 -p tcp --dport 443 -j ACCEPT # Web UI SSL iptables -A INPUT -i br0 -p tcp --dport -j ACCEPT # SSH

# IPv6 LAN → Router (user-specified ULA prefix)

ip6tables -A INPUT -s -j ACCEPT

### LAN → WAN forwarding + NAT ###

iptables -A FORWARD -i br0 -o $(get_wanface) -j ACCEPT iptables -t nat -A POSTROUTING -o $(get_wanface) -j MASQUERADE

### MTU / MSS Clamping ###

iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN \ -o $(get_wanface) -j TCPMSS --clamp-mss-to-pmtu

iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN \ -i $(get_wanface) -j TCPMSS --clamp-mss-to-pmtu

ip6tables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN \ -o $(get_wanface) -j TCPMSS --clamp-mss-to-pmtu

ip6tables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN \ -i $(get_wanface) -j TCPMSS --clamp-mss-to-pmtu

### Inbound scan/drop controls ###

iptables -N SYN_SCAN_DROP 2>/dev/null

iptables -N LOGGING 2>/dev/null

iptables -N UDP_NOISE 2>/dev/null

# Example: rate-limit noisy UDP

iptables -A INPUT -i $(get_wanface) -p udp -m conntrack --ctstate NEW \ -m recent --set --name udpnoise --rsource iptables -A INPUT -i $(get_wanface) -p udp -m recent --update \ --seconds 300 --hitcount 5 --name udpnoise --rsource -j DROP

# SYN scan handling

iptables -A INPUT -i $(get_wanface) -p tcp --syn -m state --state NEW -j SYN_SCAN_DROP iptables -A SYN_SCAN_DROP -j CONNMARK --set-mark 0x1 iptables -A SYN_SCAN_DROP -j DROP

# Example: log/drop inbound 443 traffic

iptables -A INPUT -i $(get_wanface) -p tcp --sport 443 -j LOGGING iptables -A INPUT -i $(get_wanface) -p udp --sport 443 -j LOGGING

iptables -A LOGGING -m limit --limit 2/min --limit-burst 5 \ -j LOG --log-prefix "DROP: " --log-level 4

iptables -A LOGGING -j DROP

### ICMP controls ###

# WAN: allow essential types

iptables -A INPUT -i $(get_wanface) -p icmp --icmp-type destination-unreachable -j ACCEPT iptables -A INPUT -i $(get_wanface) -p icmp --icmp-type time-exceeded -j ACCEPT iptables -A INPUT -i $(get_wanface) -p icmp --icmp-type parameter-problem -j ACCEPT iptables -A INPUT -i $(get_wanface) -p icmp --icmp-type fragmentation-needed -j ACCEPT

# WAN: drop echo-requests (external pings)

iptables -A INPUT -i $(get_wanface) -p icmp --icmp-type echo-request -j DROP

# LAN: allow limited echo-requests

iptables -A INPUT -i br0 -p icmp --icmp-type echo-request \ -m limit --limit 5/second --limit-burst 10 -j ACCEPT

iptables -A INPUT -i br0 -p icmp --icmp-type echo-request -j DROP

# IPv6: allow ICMPv6 (ND, RA, PMTU discovery)

ip6tables -A INPUT -p ipv6-icmp -j ACCEPT

### Catch-all logging ###

iptables -A INPUT -m limit --limit 5/min \

-j LOG --log-prefix "IPv4 DROP: " --log-level 4

iptables -A INPUT -j DROP