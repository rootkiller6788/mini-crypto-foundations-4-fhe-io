#!/usr/bin/env python3
import os, sys

base = os.path.dirname(os.path.abspath(__file__))

def w(relpath, s):
    full = os.path.join(base, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w', encoding='utf-8') as f:
        f.write(s)
    return len(s)

total = 0
print('Writing files...')
