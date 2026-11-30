#!/bin/bash
set -euo pipefail

export LC_ALL=C
"$1" --relocations --wide "$2" | awk '
    BEGIN {
        maps["mon_events"] = 1
        maps["mon_stats_map"] = 1
        maps["mon_config_map"] = 1
    }
    /^Relocation section / {
        section = $3
        program = section ~ /^\047\.rela?(tp_btf\/|raw_tp\/|tracepoint\/)/
        if (program)
            sections[section] = 1
    }
    program && $3 == "R_BPF_64_64" && $5 in maps {
        uses[section, $5] = 1
        if ($5 in symbol_index && symbol_index[$5] != $2) {
            print "Multiple ELF symbols used for " $5 > "/dev/stderr"
            failed = 1
        }
        symbol_index[$5] = $2
    }
    END {
        for (section in sections) {
            count++
            for (map in maps) {
                if (!uses[section, map]) {
                    print section " lacks a relocation to " map > "/dev/stderr"
                    failed = 1
                }
            }
        }
        if (count != 13) {
            print "Expected 13 program relocation sections, found " count + 0 > "/dev/stderr"
            failed = 1
        }
        if (failed)
            exit 1
        print "13 program sections reference the same three shared map symbols"
    }
'
