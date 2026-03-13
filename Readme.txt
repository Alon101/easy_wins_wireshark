Triage-Tool-Wiresahrk.sh README
==============================


Overview
--------
'Triage-Tool-Wiresahrk.sh'is a tool to help analysts gather "Easy wins" while working on a PCAP file.
this script gathers initial information such as Source and Destination IPs, dns query names, http hosts
and suspicious URIs. it then showcases the top and bottom of these options, according to the -n flag,
which sets the amount of output given.

What it does
------------
1. Reads a PCAP file.
2. scans the file for Source and Destination IPs, dns query names, http hosts and suspicious URIs.
3. Prints: top and bottom values for each option.

Display Output
---------
Display Output is set to 5 by default, but can be changed by the user, user the -n flag.

Usage
-----
* you can try the script on the malware.pcap file provided."
```bash
./Triage-Tool-Wireshark.sh [filename].pacp
```
\\
```bash
./Triage-Tool-Wireshark.sh -n 10 [filename].pacp
```

Options
-------
- `-h`  
  Show a short help message and exit.
- `-n`
  Set Display Output

Validation
----------
The script checks that the file provided exists, and is indeed a pcap\pcapng file.

Requirements
------------
- Bash
- `grep`
- `awk`
- `sort`
- `uniq`
- `head`

Example Output
!! NOTE: you can add or delete file extentions that will be added to the suspicious uri section throgh the code. 
-------
```bash
$ ./Triage-Tool-Wireshark.sh -n 3 malware.pcap 
Display output set to 3
Analyzing file: malware.pcap

=== Suspicious URIs ===
----------------------------------------
Count      URI
----------------------------------------
No suspicious download URIs found.

=== top 3 Source IPs ===
----------------------------------------
Count      Source IP
----------------------------------------
24118      10.1.21.58
11674      10.1.21.2
11470      104.21.46.67

=== bottom 3 Source IPs ===
----------------------------------------
Count      Source IP
----------------------------------------
2          0.0.0.0
3          10.1.21.1
5          142.250.115.113

=== top 3 Destination IPs ===
----------------------------------------
Count      Destination IP
----------------------------------------
27010      10.1.21.58
11728      10.1.21.2
8252       104.21.46.67

=== bottom 3 Destination IPs ===
----------------------------------------
Count      Destination IP
----------------------------------------
4          224.0.0.252
4          255.255.255.255
5          23.55.178.249

=== top 3 DNS Query Results ===
----------------------------------------
Count      DNS Query
----------------------------------------
32         edge.microsoft.com
27         wpad.win11office.com
27         wpad.mshome.net

=== bottom 3 DNS Query Results ===
----------------------------------------
Count      DNS Query
----------------------------------------
2          login.live.com
2          mtalk.google.com
2          win-lu4l24x3ub7.win11office.com

=== top 3 HTTP Hosts ===
----------------------------------------
Count      HTTP Host
----------------------------------------
7          239.255.255.250:1900
6          whitepepper.su
1          www.msftconnecttest.com

=== bottom 3 HTTP Hosts ===
----------------------------------------
Count      HTTP Host
----------------------------------------
1          clients2.google.com
1          www.msftconnecttest.com
6          whitepepper.su
```