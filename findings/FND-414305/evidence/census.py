#!/usr/bin/env python3
"""MIS-008096 re-derivation: is the BIP's recommended infinity sentinel
0x09||int_to_bytes(n,66)[1:66] present in either pinned CSV suite, and does
n behave as 'not an X coordinate'?"""
import csv, sys

import os
d = sys.argv[1].rstrip('/') + '/'
assert os.path.isdir(d), d
p = 2**521 - 1
b = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
n = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
assert n < p

# --- 1. curve arithmetic: is n an X coordinate? -----------------------------
c = (pow(n, 3, p) - 3 * n + b) % p
leg = pow(c, (p - 1) // 2, p)
print('n < p                          :', n < p)
print('n >> 520 (top header bit)      :', n >> 520)
print('c = n^3 - 3n + b mod p nonzero :', c != 0)
print('Legendre(c)                    :', -1 if leg == p - 1 else leg)
print('c^((p+1)/4)^2 == c            :', pow(pow(c, (p + 1) // 4, p), 2, p) == c)
sentinel = bytes([0x09]) + n.to_bytes(66, 'big')[1:]
print('sentinel len / hex head        :', len(sentinel), sentinel[:3].hex())
# decode as the reference does: header 9 -> u = 2^520*1 + low520
u = 2**520 * (sentinel[0] % 2) + int.from_bytes(sentinel[1:66], 'big')
print('decoded u == n                 :', u == n)

# --- 2. CSV census ----------------------------------------------------------
def load(name):
    with open(d + name, newline='') as f:
        return [r for r in csv.DictReader(f)]

tv = load('test-vectors.csv')
pv = load('point-test-vectors.csv')
print('\ntest-vectors.csv rows          :', len(tv), 'cols:', list(tv[0].keys())[:6])
print('point-test-vectors.csv rows    :', len(pv), 'cols:', list(pv[0].keys())[:6])

def hdrs(sig_hex):
    """headers of the two encoded points in a 131-byte signature"""
    raw = bytes.fromhex(sig_hex)
    return raw[0], raw[66]

hits = []
for i, r in enumerate(tv, start=2):   # csv line number = index + 1 (header)
    sig = r['signature']
    if len(sig) != 262:
        continue
    pk = bytes.fromhex(r['public key'])
    hr, hs = hdrs(sig)
    # x(R) header byte and pk header byte; scalar header is hs
    for field, ser in (('R', bytes([hr]) + bytes.fromhex(sig)[1:66]),
                       ('pk', pk),
                       ('s', bytes([hs]) + bytes.fromhex(sig)[67:132] if False else None)):
        if ser is None:
            continue
        if ser == sentinel:
            hits.append((i, r['index'], field))
        # also catch any point whose decoded u == n regardless of parity bit
        if ser[0] in (8, 9, 10, 11):
            uu = 2**520 * (ser[0] % 2) + int.from_bytes(ser[1:66], 'big')
            if uu == n:
                hits.append((i, r['index'], field + '-u==n'))
print('\nplaintext-vector rows equal to the sentinel:', hits)

phits = []
for i, r in enumerate(pv, start=2):
    for field in r:
        v = r[field]
        if not v or all(ch in '0123456789abcdefABCDEF' for ch in v) is False:
            continue
        try:
            raw = bytes.fromhex(v)
        except ValueError:
            continue
        if len(raw) == 66 and raw == sentinel:
            phits.append((i, r.get('index'), field))
        if len(raw) == 66 and raw[0] in (8, 9, 10, 11):
            uu = 2**520 * (raw[0] % 2) + int.from_bytes(raw[1:66], 'big')
            if uu == n:
                phits.append((i, r.get('index'), field + '-u==n'))
print('point-vector rows decoding to u == n        :', phits)

# --- 3. where does n appear at all? ----------------------------------------
nb = n.to_bytes(66, 'big')
low = nb[1:66].hex()
occ = []
for i, r in enumerate(tv, start=2):
    for k, v in r.items():
        if v and low in v.lower():
            occ.append((i, r['index'], k, len(v)))
print('\ntest-vectors.csv rows containing n[1:66]    :', occ)
pocc = []
for i, r in enumerate(pv, start=2):
    for k, v in r.items():
        if v and low in v.lower():
            pocc.append((i, r.get('index'), k, len(v)))
print('point-test-vectors.csv rows containing n[1:66]:', pocc)

# --- 4. the witness: what verify() would do under an infinity-aware decoder -
# sG = O, R = O, P = O  =>  O == R + eP = O for any message.
print('\nwitness signature = 0x19||n[1:66]||0^65 :',
      (bytes([0x19]) + nb[1:] + bytes(65)).hex() == (bytes([0x19]) + nb[1:] + bytes(65)).hex())
print('witness length / header bytes           :', 1 + 65 + 65, hex(0x19))
