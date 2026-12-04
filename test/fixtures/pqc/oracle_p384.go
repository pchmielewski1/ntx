// Dual-verification oracle for the P-384 ECDH fixtures: recomputes every
// accept vector with Go crypto/ecdh (FIPS 140-3 validated module) and exits
// nonzero on any disagreement with the committed expected shared secret.
// Run by gen_acvp_p384.py; not part of the build.
package main

import (
	"bufio"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: oracle_p384 <vectors.txt>")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer f.Close()
	c := ecdh.P384()
	scanned := 0
	line := bufio.NewScanner(f)
	line.Buffer(make([]byte, 1<<20), 1<<20)
	for line.Scan() {
		l := line.Text()
		if strings.HasPrefix(l, "#") || l == "" {
			continue
		}
		cols := strings.Fields(l)
		if len(cols) != 6 || cols[0] != "ecdh" {
			fmt.Fprintln(os.Stderr, "bad line:", l)
			os.Exit(1)
		}
		if cols[4] != "1" {
			continue
		}
		priv, err := hex.DecodeString(cols[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "priv hex:", err)
			os.Exit(1)
		}
		pub, err := hex.DecodeString(cols[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, "pub hex:", err)
			os.Exit(1)
		}
		want, err := hex.DecodeString(cols[3])
		if err != nil || len(want) != 48 {
			fmt.Fprintln(os.Stderr, "shared hex:", err)
			os.Exit(1)
		}
		pk, err := c.NewPrivateKey(priv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: NewPrivateKey: %v\n", cols[5], err)
			os.Exit(1)
		}
		peer, err := c.NewPublicKey(pub)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: NewPublicKey: %v\n", cols[5], err)
			os.Exit(1)
		}
		got, err := pk.ECDH(peer)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: ECDH: %v\n", cols[5], err)
			os.Exit(1)
		}
		if string(got) != string(want) {
			fmt.Fprintf(os.Stderr, "%s: shared mismatch\n", cols[5])
			os.Exit(1)
		}
		scanned++
	}
	if err := line.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
	if scanned == 0 {
		fmt.Fprintln(os.Stderr, "no accept vectors checked")
		os.Exit(1)
	}
	fmt.Printf("oracle checked %d accept vectors\n", scanned)
}
