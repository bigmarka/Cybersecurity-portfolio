# 05 · DNS-Based Firewall Rules

Course identifier placeholder: `<_your_string_>`.

The Bash script reads an IPv4 address, IPv6 address, or domain per line. It queries both A and AAAA records for domains, then adds input rules for the resolved source IPs. The script can list, save, restore, and reset the lab rules.

## Try it in a Linux lab VM

The demo uses Bash, `iptables`, `ip6tables`, `dig`, and sudo access. Run from this directory.

```sh
cp config.example.txt config.txt
sudo ./firewall.sh -config
sudo ./firewall.sh -list
```

`-config` resets the current firewall rules before installing the sample. The example uses documentation-only addresses. `-save` creates local `rulesV4` and `rulesV6` files.

## Findings

In the WSL2 lab, serial DNS lookups took about two minutes. Batches of 50 completed in about 37 seconds without reported DNS timeouts in that run. Address-based rules use the DNS results at configuration time. They can miss later DNS changes and cannot distinguish first-party resources served from the same IP.
