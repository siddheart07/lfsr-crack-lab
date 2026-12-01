#!/usr/bin/env python3
"""
LFSR PRNG cracker (CSS-style attack) - Secure Communications Lab 18

Cipher (from the lab diagram):
  R1: 12-bit LFSR, taps at bits 2 and 7
  R2: 19-bit LFSR, taps at bits 5 and 11
  Each clock: bits shift right, rightmost bit is output, XOR of taps fed in on the left.
  Each register is clocked 8 times -> one byte each.
  key_byte = (R1_byte + R2_byte) mod 255
  flag.enc = flag.png XOR keystream

Attack (same idea as the DVD CSS break):
  1. The first 16 bytes of every PNG are fixed -> XOR them with flag.enc = first 16 keystream bytes.
  2. Guess only R1 (2^12 = 4096 seeds) instead of the whole 31-bit key.
  3. For each guess: R2_byte = (key_byte - R1_byte) mod 255. The first 3 R2 bytes (24 bits)
     give R2's full 19-bit starting state directly (an LFSR's first n output bits ARE its state).
  4. Run both registers forward and check the remaining known header bytes. A match = the key.
  5. Decrypt the whole file.

The lab doesn't say exactly how "bit 2" is counted or which way bits fill a byte, so the script
tries every reasonable convention and keeps whichever one matches the PNG header.

Usage:  python3 lfsr_crack.py flag.enc [-o flag.png]
"""
import argparse
import itertools
import sys
import time

PNG_HEADER = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,   # PNG signature
                    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52])  # IHDR chunk length + type

R1_LEN, R1_TAPS = 12, (2, 7)
R2_LEN, R2_TAPS = 19, (5, 11)

# How "bit k" in the diagram maps to a list index (index 0 = leftmost cell, n-1 = output cell)
TAP_CONVENTIONS = {
    "0-based from left":  lambda k, n: k,
    "1-based from left":  lambda k, n: k - 1,
    "0-based from right": lambda k, n: n - 1 - k,
    "1-based from right": lambda k, n: n - k,
}


class LFSR:
    def __init__(self, state_bits, tap_idx):
        self.s = list(state_bits)          # s[0] = leftmost, s[-1] = output end
        self.taps = tap_idx

    def clock(self):
        out = self.s[-1]
        fb = 0
        for t in self.taps:
            fb ^= self.s[t]
        self.s = [fb] + self.s[:-1]        # shift right, feedback enters on the left
        return out

    def byte(self, msb_first):
        bits = [self.clock() for _ in range(8)]
        if not msb_first:
            bits.reverse()
        v = 0
        for b in bits:
            v = (v << 1) | b
        return v


def int_to_bits(x, n):
    return [(x >> (n - 1 - i)) & 1 for i in range(n)]


def bits_to_int(bits):
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v


def byte_to_bits(v, msb_first):
    bits = [(v >> (7 - i)) & 1 for i in range(8)]
    return bits if msb_first else bits[::-1]


def keystream(r1_seed, r2_seed, n, conv):
    tapf, msb, mod = conv
    r1 = LFSR(int_to_bits(r1_seed, R1_LEN), [tapf(k, R1_LEN) for k in R1_TAPS])
    r2 = LFSR(int_to_bits(r2_seed, R2_LEN), [tapf(k, R2_LEN) for k in R2_TAPS])
    out = bytearray(n)
    for i in range(n):
        out[i] = (r1.byte(msb) + r2.byte(msb)) % mod
    return bytes(out)


def crack(enc, verbose=True):
    ks = bytes(c ^ p for c, p in zip(enc, PNG_HEADER))
    if verbose:
        print(f"[+] Known PNG header : {PNG_HEADER.hex(' ')}")
        print(f"[+] Encrypted header : {enc[:16].hex(' ')}")
        print(f"[+] Keystream (XOR)  : {ks.hex(' ')}")

    attempts = 0
    for (tname, tapf), msb, mod in itertools.product(TAP_CONVENTIONS.items(), (True, False), (255, 256)):
        conv = (tapf, msb, mod)
        for r1_seed in range(1, 1 << R1_LEN):          # all-zero state is useless for an LFSR
            r1 = LFSR(int_to_bits(r1_seed, R1_LEN), [tapf(k, R1_LEN) for k in R1_TAPS])
            r1_bytes = [r1.byte(msb) for _ in range(3)]
            # R2 byte = (ks - R1) mod m. With mod 255, a result of 0 could also be 255.
            options = []
            for i in range(3):
                v = (ks[i] - r1_bytes[i]) % mod
                options.append([0, 255] if (mod == 255 and v == 0) else [v])
            for combo in itertools.product(*options):
                attempts += 1
                out_bits = sum((byte_to_bits(b, msb) for b in combo), [])
                # first 19 output bits = s[18], s[17], ..., s[0]  -> reverse to get the state
                r2_state = out_bits[:R2_LEN][::-1]
                r2_seed = bits_to_int(r2_state)
                if r2_seed == 0:
                    continue
                if keystream(r1_seed, r2_seed, 16, conv) == ks:
                    if verbose:
                        print(f"[+] Convention: taps {tname}, "
                              f"{'MSB' if msb else 'LSB'}-first bytes, mod {mod}")
                    return r1_seed, r2_seed, conv, attempts
    return None, None, None, attempts


def main():
    ap = argparse.ArgumentParser(description="Crack the LFSR-encrypted PNG")
    ap.add_argument("enc", help="encrypted file, e.g. flag.enc")
    ap.add_argument("-o", "--out", default="flag_decrypted.png")
    a = ap.parse_args()

    enc = open(a.enc, "rb").read()
    print(f"[*] Loaded {a.enc} ({len(enc)} bytes)")
    print(f"[*] Full key space: 2^{R1_LEN + R2_LEN} = {2 ** (R1_LEN + R2_LEN):,} keys")
    print(f"[*] CSS-style attack: guess R1 only -> 2^{R1_LEN} = {2 ** R1_LEN:,} guesses per convention")

    t0 = time.time()
    r1, r2, conv, attempts = crack(enc)
    dt = time.time() - t0
    if r1 is None:
        print(f"[-] No key found after {attempts:,} candidates ({dt:.2f}s)")
        sys.exit(1)

    print(f"[+] KEY FOUND in {dt:.2f}s after {attempts:,} candidates")
    print(f"    R1 start state (12 bits): {r1:012b}  (0x{r1:03X})")
    print(f"    R2 start state (19 bits): {r2:019b}  (0x{r2:05X})")

    ks = keystream(r1, r2, len(enc), conv)
    dec = bytes(c ^ k for c, k in zip(enc, ks))
    open(a.out, "wb").write(dec)
    print(f"[+] Decrypted header : {dec[:16].hex(' ')}")
    print(f"[+] Wrote {a.out} - open it to read the flag/code")


if __name__ == "__main__":
    main()
