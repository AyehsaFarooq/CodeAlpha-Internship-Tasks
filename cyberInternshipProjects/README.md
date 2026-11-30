# Basic Network Sniffer

An educational packet-metadata viewer. It captures only on an interface whose
IPv4 address is in the loopback range (`127.0.0.0/8`), and displays timestamps,
source and destination addresses, protocol, TCP/UDP ports, and payload length.
It deliberately does not print payload contents, which may contain private
messages, credentials, or other sensitive data.

## Setup

Install the dependency:

```powershell
py -m pip install -r requirements.txt
```

On Windows, install Npcap and run the terminal with the permissions required
for packet capture. List interfaces:

```powershell
py .\network_sniffer.py --list-interfaces
```

Choose the loopback interface (its IPv4 address must be `127.0.0.1` or another
address in `127.0.0.0/8`) and capture for at most 30 seconds or 100 packets:

```powershell
py .\network_sniffer.py "Npcap Loopback Adapter"
```

The limits can be adjusted within the program's caps:

```powershell
py .\network_sniffer.py "Npcap Loopback Adapter" --count 250 --seconds 45
```

Loopback traffic is traffic sent between applications on the same computer.
The output helps illustrate IP addresses, transport protocols, ports, and
payload sizes without exposing the payload itself.
