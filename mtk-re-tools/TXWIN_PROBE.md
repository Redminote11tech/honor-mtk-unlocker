# TXWIN on MT6833 (Honor 90 Lite) — probe protocol

Status: static geometry located; live confirmation pending. Do **not** connect
a device until this probe is to be run — the only unit to probe is the Honor
90 Lite in preloader (USB download) mode.

## Static facts (from `preloader_a.bin`, MagicOS 7.1/9 identical image)

| Item | Value | Confidence |
|---|---|---|
| Load bias | 0x200F00 (GFH FILE_INFO, trimmed offset) | high |
| USB HW base | 0x11200000 | high (mov.w literal in IRQ) |
| USB dev struct | 0x279d9c | high (ADR in IRQ) |
| DAA gate fn | 0x24BAC8 | high (pattern + strings) |
| DAA pointer slot | 0x26DE30 | high |
| slot static value | 0x27AD8C (RAM; points to cfg/state) | high |
| state==0 → return 0 (verification disabled) | in gate fn | high |
| URB object size | 0x41c | high |
| URB payload | inlined at +0x1c, 0x400 max | high |
| URB field map | +0x10 buf ptr, +0x14 maxlen, +0x18 actual | high |
| URB candidates | 0x27a680, 0x27a718, 0x27abfc | medium (order TBD) |
| EP stride / count | 0x1c / 4 (EP0 + 3) | medium |

## What remains to confirm (order matters)

1. **Which candidate is the RX (OUT) URB.** The overflow target is the RX
   buffer; what we forge is the object immediately after it (EP/controller
   struct per the V6 variant, or TX pointer per V5).
2. **URB/EP layout adjacency** — confirm the object right below/after the RX
   buffer (the read `mt_usb_dev` / EP struct).
## Probe steps (run with the Honor in preloader mode only)

0. **Test 0 — blank-OTP / custom-key check (do this first, it may make the
   whole overflow unnecessary).** Evidence from `efuse-dump/efuse.bin`:
   the 512 KB efuse partition is 99.9% zero with no RSA root-key material
   (only `0xAAAAAAAA` fill + small fuse-config values). If OTP is genuinely
   unfused, a **self-signed DA** (our own RSA keypair) should be accepted by
   the preloader without any exploit.
   - Generate RSA keypair, sign a custom DA/preloader image.
   - Attempt upload via mtkclient/Antumbra.
   - Accepted → OTP unfused → self-signed DA path confirmed; skip TXWIN.
   - Rejected → key check lives in mask-ROM/other; proceed with the TXWIN
     overflow below.
1. If plain `Read32` is available, dump `0x27A600..0x27AC00` and verify the
   URB structs at 0x27a680/0x27a718/0x27abfc (buf ptr +0x10 → +0x1c,
   maxlen 0x400 at +0x14, dev struct 0x279d9c pointing at the RX URB).
   Also dump `0x27AD50..0x27AE00` to locate the DAA state word (expect
   0x11/0x22 near the chain pointer).
2. If plain `Read32` is blocked (memread=false — expected), go straight to
   the TXWIN attempt:
   - Trigger the overflow during the READY pre-handshake: 3 queued bulk OUTs
     of 512 B, each exceeding the 0x400 window so the forged EP/URB struct
     lands in the second 512-byte window (same technique as rodin).
   - Use the static geometry above to place the fake URB with `buf` pointing
     at the DAA state word, then complete the handshake; verify `status2 =
     0000` (prove-daa) and that the stock DA upload then succeeds.
3. Confirmations that prove success:
   - `--prove-daa` reports D7 status2 = 0000.
   - An unsigned/custom DA is accepted (arbitrary DA), i.e. the original
     `DA closed by 9 OTA` failure disappears.

## Notes / risks

- If the preloader has an updated USB driver (bounds-checked copies), the
  overflow will simply not trigger — device stays in handshake loop. If so,
  stop; do not attempt other paths.
- The old leaked auth DA for MT6833 is present locally as
  `DA_PL_M6833_HONOR.bin` — it is the DA that should be used to validate the
  gate clear.
- Keep the exact probe capture (UART/verbose) for the record.
