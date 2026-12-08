# TXWIN on MT6833 (Honor 90 Lite) — probe protocol

Status: static geometry **verified by independent RE subagents**; overflow
mechanism confirmed live. The remaining unknown is the runtime RX-URB base,
which requires an on-device pointer read (blocked) or a live TXWIN attempt.

## Static facts (verified, from `preloader_a.bin`, MagicOS 7.1/9 identical)

| Item | Value | Confidence |
|---|---|---|
| Load bias | VA = file + 0x200000 (GFH at file 0x1000) | high |
| USB HW base | 0x11200000 | high |
| USB dev struct | 0x279E9C | high |
| DAA gate fns | **0x24BBC8** + 0x24BC20 (cmp 0x11/0x22; state=0 → ret 0) | high (verified) |
| DAA pointer slot | **0x26DF30** | high (verified) |
| slot static value | 0x27AD8C (BSS, runtime-init; state word runtime-set) | high (verified) |
| gate caller | fn 0x9E70: ret-0 → "usbdl_vfy_da:disabled" | high (verified) |
| URB object size | 0x41c; payload inlined at +0x1c; buf ptr +0x10 = urb+0x1c | high (verified) |
| URB fields | +0x14 maxlen 0x400, +0x18 actual_len | high (verified) |
| URB bases (allocator-selected) | **0x279DA8, 0x27A1D8, 0x27A718** | high (verified) |
| EP map | EP1 OUT=RX, EP1 IN=TX, EP3 IN=status; RX URB ptr at [0x279EBC] runtime | high |
| **Overflow bound check** | **ABSENT** — DMA drain copies packet count into buf+actual_len, actual_len += count, no maxlen clamp (0x2467d8–0x246814) | high (verified) |
| Overflow target | BSS object immediately after the RX URB (inline payload → neighbor) | high (verified) |
| EP stride / count | 0x1c / 4 | medium |

## Remaining unknown

Which of {0x279DA8, 0x27A1D8, 0x27A718} is bound to EP1-OUT at runtime. The
mechanism is proven regardless: the drain's unbounded append writes past the
0x400 inline payload into the following BSS object.

## Probe steps (run with the Honor in preloader mode only)

0. **Test 0 — blank-OTP / custom-key check.** Evidence from
   `efuse-dump/efuse.bin`: 512 KB partition is 99.9% zero, no RSA root-key
   material. If OTP is unfused, a self-signed DA may be accepted. NOTE:
   the earlier mtkclient generic-DA test failed at DAA, which suggests the
   check is structural rather than key-specific — treat Test 0 as low
   probability, quick to try.
1. If plain `Read32` is available, dump the URB region and locate the RX
   URB (pointer at [0x279EBC]). NOTE: live READ32 returned
   `CRYPTO_INIT_FAIL (0x1000)` on this device — this path is likely closed.
2. TXWIN attempt: 3 queued bulk OUTs of 512 B during the READY
   pre-handshake; overflow the inline RX payload (0x400) to forge the URB
   (or following object) so the DAA state word (0x27AD8C chain) is zeroed,
   then complete the handshake; verify status2 = 0000 and that the stock DA
   upload then succeeds.
3. Confirmations: `--prove-daa` status2 = 0000; unsigned/custom DA accepted.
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
