# Team

## WuodOdhis — project lead, firmware application, integration

Conceived KeyMe and leads the project. Owns the firmware application, host QR tool, integration and release. BSc in Electrical Engineering.

Public CKB work: KeyMe, CKBuilders, Reflections of a CKBuilder, CellScript swap builder, Fiber LSP, CKB Agent Lock and ForecastCKB. The full record is in [`docs/08-prior-work.md`](08-prior-work.md).

## moshte ([@xmoshte](https://github.com/xmoshte)) — hardware lead

Hardware engineer, long-time friend and collaborator. Public hardware work:

| Project | What it is | Link |
|---|---|---|
| Revolv-47 | BLDC electronic speed controller with power electronics and USB-C PD; Altium design files | https://github.com/xmoshte/revolv-47_hw |
| Chavi-21 | USB-C PD 1S–4S battery charging and power source module | https://github.com/xmoshte/chavi-21_hw |
| Nielo | Raspberry Pi Compute Module 5 carrier board | https://github.com/xmoshte/nielo |
| CBC | KiCad design files for the Chord Board Controller | https://github.com/xmoshte/CBC_hw |
| CBC firmware | ZMK firmware for the Chord Board Controller | https://github.com/xmoshte/cbc_fw |
| Semgdaq | PCB manufacturing files, firmware and applications for a biosignals board | https://github.com/xmoshte/semgdaq_fw |
| DE10-ext | DE10 Nano extension board with USB, VGA and audio | https://github.com/xmoshte/de10ext |
| S3 audio | ESP32-S3 hand-held audio communication unit | https://github.com/xmoshte/s3audiohh |
| Dimmer | LED dimmer board with Choc v1 buttons | https://github.com/xmoshte/dimmer |
| USB hub | USB hub designed in Altium | https://github.com/xmoshte/usbhub |
| CarnLog | Zephyr RTOS firmware for an OBD-II datalogger | https://github.com/xmoshte/carnlog |
| SpOil-CC | STM32Cube firmware for the SpOil-CC hardware | https://github.com/xmoshte/SpOil-CC_fw |
| Biosignals Cobot | Design files and documentation for a biosignals-controlled robotic arm | https://github.com/xmoshte/Biosignals_Cobot |

## duongja ([@duongja](https://github.com/duongja)) — contracted software engineer (not on the grant)

Wrote the PSCT v0 specification and the reference implementation (verifier, coordinator, signer and tests) as a paid contractor. Not a team member, not in the budget, and receives no part of this grant.

## Split of work

- **xmoshte:** carrier board, power path, battery/USB-C, enclosure, assembly, bring-up and hardware test.
- **WuodOdhis:** firmware application, host QR tool, integration and release.
- **duongja (contractor):** PSCT v0 specification and reference implementation (verifier, coordinator, signer and tests).

The $7,638 development budget is shared between WuodOdhis and xmoshte. duongja was paid separately as a contractor and receives no part of it. The hardware BOM is separate and kept at cost.
