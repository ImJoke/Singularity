#!/usr/bin/env python3
"""Fragment + XOR the built .ko (author's technique 2, disk-side half).
Emits chunk_NNN.bin + metadata.json for loader.c."""
import argparse, os, secrets

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--chunk', type=int, default=65536)
    args = ap.parse_args()

    data = open(args.input, 'rb').read()
    key = secrets.token_bytes(16)

    os.makedirs(args.output, exist_ok=True)
    n = 0
    for i in range(0, len(data), args.chunk):
        chunk = bytearray(data[i:i+args.chunk])
        for j, b in enumerate(chunk):
            chunk[j] = b ^ key[j % 16]
        open(os.path.join(args.output, f"chunk_{n:03d}.bin"), 'wb').write(bytes(chunk))
        n += 1

    open(os.path.join(args.output, 'metadata.json'), 'w').write(
        '{\n'
        f'  "original_size": {len(data)},\n'
        f'  "num_fragments": {n},\n'
        f'  "chunk_size": {args.chunk},\n'
        f'  "xor_key": "{key.hex()}"\n'
        '}\n')
    print(f"[+] {n} fragments ({len(data)} bytes) -> {args.output}")

if __name__ == '__main__':
    main()
