#!/bin/bash

config="config.txt"
rulesV4="rulesV4"
rulesV6="rulesV6"

function firewall() {
    if [ "$EUID" -ne 0 ];then
        printf "Please run as root.\n"
        exit 1
    fi
    if [ "$1" = "-config"  ]; then
        # Read the configuration before clearing the current rules.
        if [[ ! -f "$config" || ! -r "$config" ]]; then
            printf 'Copy config.example.txt to %s before running -config.\n' "$config" >&2
            return 1
        fi
        firewall -reset
        count=0
        while IFS= read -r line || [ -n "$line" ]; do
            [ -z "$line" ] && continue

            if [[ "$line" == *:* ]]; then
                ip6tables -A INPUT -s "$line" -j REJECT
            elif [[ "$line" =~ ^[0-9.]+$ ]]; then
                 iptables -A INPUT -s "$line" -j REJECT
            else
                (
                dig +short A "$line" | grep -E '^[0-9.]+$' | while IFS= read -r ip; do
                    iptables -w -A INPUT -s "$ip" -j REJECT
                done
                dig +short AAAA "$line" | grep -E '^[0-9a-fA-F:]+$' | while IFS= read -r ip; do
                    ip6tables -w -A INPUT -s "$ip" -j REJECT
                done
                )&
                count=$((count + 1))
                if [ $((count%50)) -eq 0 ]; then
                    wait
                fi
            fi
        done < "$config"
        wait
        # ...
        # ...

    elif [ "$1" = "-save"  ]; then
        # Save rules to $rulesV4/$rulesV6 files.
        iptables-save > "$rulesV4"
        ip6tables-save > "$rulesV6"


    elif [ "$1" = "-load"  ]; then
        # Load rules from $rulesV4/$rulesV6 files.
         iptables-restore < "$rulesV4"
         ip6tables-restore < "$rulesV6"




    elif [ "$1" = "-reset"  ]; then
        # Reset IPv4/IPv6 rules to default settings (i.e. accept all).
        #Delete rules
        iptables -F
        ip6tables -F
        #Reset Default Policies

        iptables -P INPUT ACCEPT
        iptables -P OUTPUT ACCEPT
        iptables -P FORWARD ACCEPT

        ip6tables -P INPUT ACCEPT
        ip6tables -P OUTPUT ACCEPT
        ip6tables -P FORWARD ACCEPT




    elif [ "$1" = "-list"  ]; then
        # List IPv4/IPv6 current rules.
        echo "        IPv4 Rules        "
        iptables -S
        echo "        IPv6 Rules        "
        ip6tables -S


        # ...
        # ...


    elif [ "$1" = "-help"  ]; then
        printf "This script is responsible for creating a simple firewall mechanism. It rejects connections from specific domain names or IP addresses using iptables/ip6tables.\n\n"
        printf "Usage: $0  [OPTION]\n\n"
        printf "Options:\n\n"
        printf "  -config\t  Configure adblock rules based on the domain names and IPs of '$config' file.\n"
        printf "  -save\t\t  Save rules to '$rulesV4' and '$rulesV6'  files.\n"
        printf "  -load\t\t  Load rules from '$rulesV4' and '$rulesV6' files.\n"
        printf "  -list\t\t  List current rules for IPv4 and IPv6.\n"
        printf "  -reset\t  Reset rules to default settings (i.e. accept all).\n"
        printf "  -help\t\t  Display this help and exit.\n"
        exit 0
    else
        printf "Wrong argument. Exiting...\n"
        exit 1
    fi
}

firewall $1
exit 0
