#!/usr/bin/env python3
"""
Simulated challenge server: builds a PNG with a test flag and encrypts it with a random
LFSR key exactly as the lab diagram describes. Use it to test lfsr_crack.py before
running it on the real flag.enc from Brightspace.

Usage: python3 make_test.py [--flag "FLAG{...}"]
Writes: test_flag.png, test_flag.enc  (and prints the secret key so you can confirm the crack)
"""
import argparse
import random
from PIL import Image, ImageDraw
from lfsr_crack import keystream, TAP_CONVENTIONS

ap = argparse.ArgumentParser()
ap.add_argument("--flag", default="FLAG{t3st_lfsr_css_att4ck}")
a = ap.parse_args()

img = Image.new("RGB", (420, 80), "white")
ImageDraw.Draw(img).text((20, 30), a.flag, fill="black")
img.save("test_flag.png")
png = open("test_flag.png", "rb").read()

r1 = random.randrange(1, 1 << 12)
r2 = random.randrange(1, 1 << 19)
conv = (TAP_CONVENTIONS["1-based from left"], True, 255)
ks = keystream(r1, r2, len(png), conv)
open("test_flag.enc", "wb").write(bytes(p ^ k for p, k in zip(png, ks)))

print(f"[server] secret R1 = {r1:012b} (0x{r1:03X})")
print(f"[server] secret R2 = {r2:019b} (0x{r2:05X})")
print(f"[server] wrote test_flag.png ({len(png)} bytes) and test_flag.enc")
