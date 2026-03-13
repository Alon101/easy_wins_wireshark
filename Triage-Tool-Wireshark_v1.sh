#!/bin/bash
#check if tshark is installed or not.
if ! command -v tshark >/dev/null 2>&1; then 
printf "Error: tshark is not installed.\n" >&2 
exit 1 
fi
display_output=5 # value i need for the -n flag later
# function to get top\bottom values of different variables
# important note - right now this script runs tshark a few time, a fix could be scan once, use then.


count() {
    local field="$1" # what do we want to extract from tshark
    local header="$2" #what we're counting
    local mode="$3" # this should show ascending and descending
    local sort_type # top or bottom of the field

    if [[ "$mode" == "top" ]]; then
        sort_type="-nr"
    else
        sort_type="-n"
    fi
        printf -- "%-10s %s\n" "Count" "$header"
        printf -- "----------------------------------------\n"
        tshark -r "$pcap" -T fields -e "$field" | 
        tr ',' '\n'                             | 
        grep -v '^$'                            |
        sort                                    | 
        uniq -c                                 | 
        sort "$sort_type"                       | 
        head -"$display_output"                 | 
        awk '{printf "%-10s %s\n", $1, $2}' 
}
# function to get Suspicious URIs
sus_uri() {
    local sus_result=$(
    tshark -r "$pcap" -T fields -e http.request.uri                            | 
    grep -v '^$'                                                               | 
    grep -v '^\*$'                                                             | 
    grep -Ei '\.(exe|dll|ps1|bat|jar|zip|msi|vbs|hta|js|scr|rar|gz|tar)(\?|$)' | 
    sort                                                                       |
    uniq -c                                                                    |
    sort -nr                                                                   |
    head -"$display_output"                                                    | 
    awk '{printf "%-10s %s\n", $1, $2}'
    )
    if [[ -n "$sus_result" ]]; then
        printf "%s\n\n" "$sus_result"
    else
        printf "No suspicious download URIs found.\n\n"
    fi 
}
while getopts "hn:" flag; do
    case $flag in
        h)
            printf "this tool helps extract initial information from a pcap file.\n"
            printf "this includes:\n" 
            printf "%-3s* top Source and Destination IPs.\n"
            printf "%-3s* DNS Queries.\n"
            printf "%-3s* Downloaded Files.\n"
            printf "%-3s* Unusual protocols.\n"
            printf -- "-------------------------------------------------------------------------------------------------------\n"
            printf -- "-h Show help\n"
            printf -- "-n Number of results per section (default=5)\n"
            exit 0
            ;;
        
        #given the -n flag, decide how many results you want - number cannot be equal to 0.
        n) 
            if [[ $OPTARG =~ ^[1-9][0-9]*$ ]]; then
                display_output=$OPTARG
                printf "Display output set to $OPTARG\n"
            else
                printf "Error: Value has to be a positive number\n"
                exit 1
            fi
            ;;
    esac
done
shift $((OPTIND - 1))
if [[ "$#" -eq 0 ]]; then
    printf "Usage: %s <pcap_file>\n" "$0"
    exit 1
elif [[ $# -gt 1 ]]; then
    printf "Error: the script accepts only one argument.\n"
    exit 1
elif [[ ! -f "$1" ]]; then 
    printf "Error: file does not exist.\n"
    exit 1
fi
pcap="$1" 
    printf "Analyzing file: %s\n\n" "$pcap"
# ----------------------------------------------------------------
    printf "=== Suspicious URIs ===\n"
    printf -- "----------------------------------------\n"
    sus_uri
# ----------------------------------------------------------------
    printf "=== top %s Source IPs ===\n" "$display_output"
    count ip.src "Source IP" "top"

    printf "\n=== bottom %s Source IPs ===\n" "$display_output"
    count ip.src "Source IP" "bottom"
# ----------------------------------------------------------------
    printf -- "\n=== top %s Destination IPs ===\n" "$display_output"
    count ip.dst "Destination IP" "top"

    printf -- "\n=== bottom %s Destination IPs ===\n" "$display_output"
    count ip.dst "Destination IP" "bottom"
# ----------------------------------------------------------------
    printf -- "\n=== top %s DNS Query Results ===\n" "$display_output"
    count dns.qry.name "DNS Query" "top"

    printf -- "\n=== bottom %s DNS Query Results ===\n" "$display_output"
    count dns.qry.name "DNS Query" "bottom"
# ----------------------------------------------------------------
    printf -- "\n=== top %s HTTP Hosts ===\n" "$display_output"
    count http.host "HTTP Host" "top"

    printf -- "\n=== bottom %s HTTP Hosts ===\n" "$display_output"
    count http.host "HTTP Host" "bottom"
# ----------------------------------------------------------------