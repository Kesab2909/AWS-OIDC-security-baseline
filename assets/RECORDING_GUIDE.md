# Terminal Demo Recording Guide (`assets/demo.gif`)

This guide captures a crisp 20-second terminal walkthrough showing `python3 scripts/scan_account.py --demo` and `make verify` to produce `assets/demo.gif` for [`README.md`](../README.md).

---

## Option A — `asciinema` + `agg` (Linux / WSL / macOS)

1. Install [`asciinema`](https://asciinema.org/) and [`agg`](https://github.com/asciinema/agg).
2. Record a clean 20-second session from the repository root:

```bash
asciinema rec assets/demo.cast --cols 110 --rows 32 --overwrite --command 'bash -c "
  clear
  printf \"\$ python3 scripts/scan_account.py --demo\n\"
  sleep 0.6
  python3 scripts/scan_account.py --demo
  sleep 2.5
  printf \"\n\$ make verify\n\"
  sleep 0.6
  make verify
  sleep 2.5
"'
```

3. Render `assets/demo.cast` to an optimized GIF:

```bash
agg \
  --cols 110 \
  --rows 32 \
  --font-size 14 \
  --theme dracula \
  --speed 1.25 \
  assets/demo.cast \
  assets/demo.gif
```

---

## Option B — Charm `vhs` (`assets/demo.tape`)

1. Install [Charm `vhs`](https://github.com/charmbracelet/vhs).
2. Save the following tape as `assets/demo.tape`:

```tape
Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 720
Set Theme "Dracula"
Set TypingSpeed 35ms

Type "python3 scripts/scan_account.py --demo"
Enter
Sleep 3s

Type "make verify"
Enter
Sleep 6s
```

3. Generate `assets/demo.gif`:

```bash
vhs assets/demo.tape
```
