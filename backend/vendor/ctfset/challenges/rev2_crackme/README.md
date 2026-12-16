# Reverse 2 - Crackme (Hard)

`./crackme` reads a line from stdin. Enter the right password and it prints the
flag; anything else gets you "Nope.". The check is not a plain string compare -
you'll need to disassemble it to see what it's actually doing, and the logic is
fully invertible once you understand it (no brute force needed).

**Flag format:** `CTFSET{...}`
