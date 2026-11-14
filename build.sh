#!/bin/sh
set -e
cd "$(dirname "$0")"
nasm -f bin -o bin/DSNET.COM src/dsnet.asm
nasm -f bin -o bin/DOSHARE.COM src/doshare.asm
echo "Fertig."
