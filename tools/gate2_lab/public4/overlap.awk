# Input files have one normalized document per line, starting with the controls.
# Retain only windows seen in the controls. Memory does not scale with the training set.
function key(i) { return $i " " $(i+1) " " $(i+2) " " $(i+3) " " $(i+4) }
BEGIN { OFS="\t"; print "split", "rows", "shared_5grams", "affected_controls" }
ARGIND == 1 {
    if (NF < 5) { invalid=1; next }
    n=FNR
    for (i=1; i<=NF-4; i++) {
        g=key(i)
        windows[n][g]=1
        sought[g]=1
    }
    next
}
{
    for (i=1; i<=NF-4; i++) {
        g=key(i)
        if (g in sought) found[g]=1
    }
}
ENDFILE {
    if (!FNR) invalid=1
    if (!invalid && ARGIND>1) {
        hits=0
        for (r=1; r<=n; r++) {
            for (g in windows[r]) if (g in found) { exclusion[r]=1; hits++; break }
        }
        name=FILENAME; sub(/^.*\//,"",name)
        print name, FNR, length(found), hits
        delete found
    }
}
END {
    if (invalid || !n || ARGIND<2) exit 1
    for (r=1; r<=n; r++) {
        if (r in exclusion) continue
        conflict=0
        for (g in windows[r]) if (g in taken) { repeats[g]=1; conflict=1 }
        if (conflict) { redundant++; continue }
        for (g in windows[r]) taken[g]=1
        print r > keep
        kept++
    }
    print "internal", n, length(repeats), redundant+0
    if (!kept) exit 1
}
