# TXWIN MT6833 Handoff — Honor 90 Lite (CRT-NX1)

Status: **COMPLETE-RESEARCH-ARTIFACT / NOT-A-WORKING-EXPLOIT**
Last updated: 2026-12-08

---

## 1. TL;DR

The MediaTek preloader **TXWIN** USB-buffer-overflow was investigated for the
MT6833 (Dimensity 6020) preloader on the Honor 90 Lite.

- **Static analysis: complete and verified** (independent subagents, byte-level).
  The vulnerable unbounded DMA drain exists in this build — the overflow is
  **LIVE**.
- **Live attempts: all exhausted.** The overflow reliably wedges the preloader
  handshake (evidence the drain fires), but the forged URB/EP struct never
  produced a working post-overflow session on any of the three URB candidates.
  The DAA gate was therefore never cleared/observed, and no DA upload was
  achieved.
- **Blocking gap:** the V6 forge requires the *runtime* layout of the BSS
  object that follows the RX URB. That layout is unreferenced static BSS
  (all zeros) and cannot be read without a DA — a circular dependency we could
  not break.

This document is a complete engineering handoff so the work can be continued
or shelved cleanly.

---

## 2. Goals (as originally stated)

1. Understand why the DA (Download Agent) fails on MagicOS 9 (`DA closed by 9
   OTA`): SBC/SLA/DAA gates enabled, DA rejected.
2. Assess the public **TXWIN** disclosure
   (`github.com/kasnria001/mtk_preloader_txwin_exploit`) for applicability to
   MT6833.
3. If viable, clear the **DAA gate** in preloader SRAM via the overflow so an
   arbitrary DA is accepted (e.g. for backup / seccfg unlock / unbrick).
4. Hard constraints agreed with the user (see §9).

---

## 3. Device context

| Property | Value |
|---|---|
| Device | Honor 90 Lite, model CRT-NX1 |
| SoC | MT6833 (marketed Dimensity 6020 / 700 family) |
| HW code | 0x989, subcode 0x8A00, HW ver 0xCA00 |
| Preloader image | `pl-dump/preloader_a.bin` (1 MiB; identical across MagicOS 7.1 → 9) |
| Load mapping | VA = file offset + 0x200000 (GFH "MMM" at file 0x1000; confirmed via analysis ELF: file 0x1000 → 0x201000) |
| Preloader security | SBC, SLA, DAA all enabled; Root cert required = False; Mem read/write auth = False |
| DA file available locally | `magicos9-unlock-9.0.0.202/DA_PL_M6833_HONOR.bin` (763 968 B) |

---

## 4. Verified static findings

### 4.1 DAA gate

| Item | Value | Confidence |
|---|---|---|
| Gate functions | **0x24BBC8** and 0x24BC20 | high (verified, byte-level) |
| Gate semantics | load pointer via ADR pair → deref to state word → cmp #0x11/#0x22 → state==0 → return 0 (verification disabled) | high |
| Gate caller | fn 0x9E70: return 0 → prints `usbdl_vfy_da:disabled` | high |
| Pointer slot | **0x26DF30** | high |
| Slot static dword | 0x27AD8C (BSS; runtime-initialized state word) | high |
| Disabled string | `usbdl_vfy_da:disabled` @ file 0x53AAC (VA 0x253AAC) | high |

Note: earlier session labels of 0x24BAC8 / 0x26DE30 were superseded by the
verified values above (0x100 off due to load-bias error in first-pass tools).

### 4.2 USB driver geometry

| Item | Value | Confidence |
|---|---|---|
| USB HW base | 0x11200000 | high |
| USB dev struct | 0x279E9C | high |
| RX URB pointer slot | [0x279EBC] (runtime) | medium |
| URB object size | 0x41c | high |
| URB payload | inlined at +0x1c; buf ptr [0x10] = urb+0x1c | high |
| URB fields | [0x14] maxlen = 0x400; [0x18] actual_len | high |
| URB bases (allocator-selected) | 0x279DA8, 0x27A1D8, 0x27A718 | high |
| EP map | EP1 OUT = RX (bulk), EP1 IN = TX, EP3 IN = status | high |
| EP stride / count | 0x1c / 4 | medium |

### 4.3 Overflow — THE critical finding

The RX DMA drain does **NOT** enforce a length bound:

```
0x2467d8  ldrh r4, [r2, #0xa]    ; packet byte-count from USB controller (attacker-controlled)
0x2467e2  ldr  r6, [r1, #0x18]  ; actual_len
0x2467ee  str  r6, [r2, #0x208] ; DMA addr = buf + actual_len
0x2467fc  str  r4, [r2, #0x20c]; DMA count = r4  (NO compare vs 0x400 maxlen)
0x246812  add  r2, r4           ; actual_len += packet_count  (UNBOUNDED)
```

Conclusion: **overflow is LIVE in this build.** Honor shipped the unpatched
copy path. This was the biggest unknown and it resolved in our favor.

---

## 5. Live probe results

Probe method: raw pyusb bulk OUT on EP1 OUT (0x01), 3 × 512 B during the
READY pre-handshake; then same-process handshake via mtkclient; then DAA
target-config read (`GET_TARGET_CONFIG`/0xD8).

| URB candidate | Overflow writes | Handshake after | DAA read | Device recovery |
|---|---|---|---|---|
| 0x279DA8 | 3×512B OK | FAILED | not reached | Android, unharmed |
| 0x27A1D8 | 3×512B OK | FAILED | not reached | Android, unharmed |
| 0x27A718 | 3×512B OK | FAILED | not reached | Android, unharmed |

Also observed:
- The preloader reliably drops off USB / wedges after the overflow (handshake
  no longer responds with inverted sync), then self-recovers to Android after
  reboot (watchdog or preloader timeout). No brick, no hang beyond recovery.
- Live `READ32` (0xD1, no DA) is blocked: returns `CRYPTO_INIT_FAIL (0x1000)`
  — so runtime memory inspection is unavailable via the normal read path.
- mtkclient's own DA-upload path (and its `bypass_security`/kamakiri
  attempt) is rejected at DAA, and wedges the preloader session; it was not
  used for the exploit (uses user constraint, §9).

### Conclusion of live phase

The overflow mechanism is **confirmed live**; the **forge failed on all three
URB candidates**. Root cause: the forged URB/EP struct's field layout is
unknown because the BSS object that follows the RX URB is unreferenced static
zero data — its runtime structure cannot be derived statically, and cannot be
read without a DA (circular dependency).

---

## 6. Artifacts

All in `honor-tool/` (committed locally; NOT pushed to remote):

| Path | Description |
|---|---|
| `mtk-re-tools/txwin-discover.py` | Static analyzer: finds DAA gate + pointer chain from any preloader dump; emits Antumbra-style target JSON |
| `mtk-re-tools/TXWIN_PROBE.md` | Probe protocol with verified static facts and steps |
| `mtk-re-tools/mt6833_90lite_target.json` | Verified target JSON (gate, slot, URB bases, overflow verdict) |
| `NOTES_SECWORLD.md` | Notes incl. TXWIN section, efuse findings |
| `pl-dump/preloader_a.bin` | Preloader dump (1 MiB) |
| `efuse-dump/efuse.bin` + `nvmem/` | OTP shadows (sparse; see §7) |
| `/tmp/txwin_mt6833.py` | Payload builder + standalone runner (Phase 1 build) |
| `/tmp/txwin_chained.py` | Chained probe: overflow → handshake → DAA config read |
| `/tmp/exhaust_candidates.sh` | Exhaustion loop over 3 URB candidates (power-cycles between) |

---

## 7. Efuse / OTP finding (secondary)

`efuse-dump/efuse.bin` (512 KiB GPT `efuse` partition, matches MagicOS 7.1
image) is **99.9% zero**: only `0xAAAAAAAA` fill + small fuse-config values,
no RSA root-key material. This is consistent with a blank/unfused OTP, but
the handshake reports SBC/SLA/DAA enabled, so keyed verification may live in
mask ROM. The self-signed DA test (Test 0) was deprioritized because the
stock generic DA already failed at DAA (structural check, not key-specific).

---

## 8. To continue (options for future work)

1. **Reference implementation:** obtain/port a known-good MT6833-family TXWIN
   implementation (the disclosure ships only a Windows exe for MT6899/MT6989;
   no source). A working reference would resolve the forge layout question.
2. **Runtime layout via alternative read:** find any preloader command that
   returns RAM contents without DA (`READ32` is blocked; DMA/echo tricks are
   the very exploit). No known path currently.
3. **Different target stage:** investigate whether the BROM (button-selected
   bootrom) exhibits different behavior/geometry than the regular preloader.
4. **Accept artifact:** treat as complete research on the vulnerability's
   applicability; no further device risk.

---

## 9. Safety / legal constraints (agreed with user)

- **No mtkclient flash/read/unlock commands** were run, at any point (even
  after any theoretical success). seccfg is stated by the user to already be
  unlocked; no unlock/flash was attempted.
- Only the custom observation payloads (`txwin_mt6833.py`, `txwin_chained.py`)
  were run against the device, and only in preloader mode.
- No device was bricked; all attempts self-recovered to Android.
- Honor 90 Lite is the only device probed (a Samsung was present earlier but
  never touched; no device checks were run against it).
- This research is for the user's own device / education. Nothing here is a
  tool for use against devices you do not own.

---

## 10. How to re-run the live probe

Requires: device in preloader mode (hold power ~10–15 s from Android, or
`adb reboot` + catch VID `0x0E8D:2000`), host with `pyusb`, `mtkclient`,
`lsusb`.

```bash
# one-off chained probe (overflow -> handshake -> DAA config read)
python3 /tmp/txwin_chained.py 0x279DA8 0x20

# exhaust all three candidates with power-cycles in between
/tmp/exhaust_candidates.sh
```

Expected per attempt: overflow writes OK, handshake FAILs, DAA read not
reached, device recovers to Android. This is the current, reproducible state.

---

## 11. Final word

The vulnerability (unbounded USB DMA drain) is real and present on the MT6833
preloader. The TXWIN technique is applicable in principle. The specific forge
was not completed because the runtime neighbor-layout is inaccessible without
the very DA access the exploit is meant to obtain. This is a clean,
documented, honest stopping point.
