# Extended-Grip Enclosure & PoE Power Build Guide (Theoretical / Untested)

> [!WARNING]
> **This build is theoretical and has not been assembled or tested on live hardware.**
>
> The author chose **not** to build this PoE + internal battery variant and instead runs a much simpler external USB-C / MagSafe power bank setup. This guide, circuit diagram, and CAD shell are kept in the repository for anyone who specifically wants to experiment with **powering and charging a Raspberry Pi 4 JackTrace unit directly over Ethernet (PoE)** while keeping hardware cable TDR working.

---

## Do You Actually Need This Build?

**For most people, no.** A standard `5 V / 3 A` USB-C power bank (or slim stick-on MagSafe power bank) with the **[Minimal Field Bumper Enclosure](minimal/01_field_bumper/README.md)** is:

- **Built and verified** on real hardware
- **Zero soldering** and zero custom power wiring
- **Smaller, lighter, and cheaper** (`~138 × 93 × 39 mm` vs `173 × 96 × 63 mm`)
- Just as capable for every diagnostic feature in JackTrace (including Broadcom hardware cable TDR)

**Only attempt this extended build if** you specifically want an all-in-one handheld with:
1. An internal UPS battery (**PiSugar 3 Plus**, `5000 mAh`) so the Pi does not reboot when you unplug from a wall jack, **and**
2. Live charging directly from **IEEE 802.3af/at PoE** switches *and/or* USB-C without losing hardware cable TDR.

---

## 1. Why PoE + Cable TDR Needs Special Wiring

Normally, powering a Raspberry Pi over PoE is easy: plug an inexpensive inline PoE splitter in front of the Ethernet jack. **On JackTrace, an inline splitter breaks hardware cable TDR**, because the splitter sits between the wall cable and the Pi 4's Broadcom Ethernet PHY, blocking or distorting the diagnostic pulses.

To keep **both** PoE charging and accurate hardware cable TDR, the `48 V` PoE power must be pulled **after** the Raspberry Pi 4's onboard RJ45 MagJack via its dedicated **4-pin PoE header** into an isolated **Waveshare PoE HAT (C)**.

However, that introduces a second electrical problem: by default, the Waveshare PoE HAT (C) feeds `5 V` directly onto the Raspberry Pi's GPIO `5 V` rail (pins `2` and `4`), and the PiSugar 3 Plus *also* feeds `5 V` onto the Pi's `5 V` rail via its bottom pogo pins. **Two independent `5 V` regulators must never drive the same rail at the same time.**

### The Theoretical Solution: Isolate GPIO `5 V` + Dual Ideal Diode OR-ing

1. **Isolate GPIO Pins 2 & 4 (`+5 V`)** on the Waveshare PoE HAT (C) so it can *never* power the Pi directly through the 40-pin header.
2. Take the PoE HAT (C)'s **isolated `5 V / 4 A` USB-A power output** and route it through **Ideal Diode #1**.
3. Route an **external USB-C female breakout** (with `5.1 kΩ` CC1/CC2 pulldown resistors so USB-C PD chargers supply `5 V`) through **Ideal Diode #2**.
4. Combine both ideal diode outputs into a single backfeed-protected `+5 V` line feeding the **PiSugar 3 Plus charging input**.
5. Let the **PiSugar 3 Plus** be the *only* power source feeding the Raspberry Pi 4 and Waveshare 5" DSI display (via its bottom pogo pins), providing seamless UPS battery failover whenever Ethernet or USB-C is unplugged.

### Circuit Diagram

![Theoretical Dual-Input PoE and USB-C Power Circuit Diagram](poe_power_circuit.svg)

<details>
<summary>Text / ASCII Equivalent of the Power Circuit</summary>

```text
Wall Jack (802.3af/at PoE)
  │
  ▼
Pi 4 RJ45 MagJack ──► 4 Data Pairs ──► Broadcom PHY (Hardware TDR stays 100% intact)
  │
  │  4-pin PoE Header (37–57 V PoE primary)
  ▼
Waveshare PoE HAT (C)   [CRITICAL: GPIO Pins 2 & 4 (+5 V) DISCONNECTED / ISOLATED]
  │  Isolated 5 V / 4 A USB-A Power Output
  │
  ├──► [Optional: INA219 VIN+ → VIN-] (measures active 5 V PoE power safely on secondary side)
  │
  ▼
Ideal Diode #1 (IN+ → OUT+, <30 mV drop) ───┐
                                            ├──► Combined +5 V Charge Rail (20 AWG, Zero Backfeed)
External USB-C Breakout (5.1 kΩ CC1/CC2)    │           │
  │  VBUS (+5 V)                            │           ▼
  ▼                                         │    PiSugar 3 Plus (5000 mAh LiPo UPS)
Ideal Diode #2 (IN+ → OUT+, <30 mV drop) ───┘           │
                                                        │ Bottom pogo pins (5 V / 3 A)
Common Secondary GND Bus (20 AWG):                      ▼
  USB-C GND ── PoE HAT USB-A GND ── D1/D2 GND ── PiSugar GND   Raspberry Pi 4 + 5" DSI LCD
```

</details>

> [!CAUTION]
> **Critical Electrical Rules**
> 1. **Never let both the Waveshare PoE HAT (C) and the PiSugar 3 Plus drive the Pi 4's `5 V` rail at once.** Before seating the PoE HAT (C), physically remove, bend out, or insulate GPIO pins `2` and `4` on the HAT's female header (or use only a short 4-pin stacking header on the 2×2 PoE header with M2.5 standoffs).
> 2. **Bench-test with a multimeter before connecting the Pi 4.** Verify `~5.0 V` at the combined output and `0 V` backfed to the unused input before plugging in the Pi or PiSugar.
> 3. **Respect the `48 V` isolation barrier.** Never wire a non-isolated sensor between the PoE HAT's `48 V` primary side and the Pi's I2C/GND pins — doing so breaks IEEE 802.3af/at galvanic isolation and creates a ground-loop fault hazard when a grounded USB-C charger is attached.

---

## 2. Enclosure Overview & CAD Files

The extended-grip shell adds a dedicated left-hand electronics bay (`41 × 78 × 54 mm`) alongside the Raspberry Pi 4 stack to house the USB-C breakout, dual ideal diodes, guarded power button, and optional PoE power-sensing boards.

<p align="center">
  <img src="previews/preview_front_iso.png" alt="Extended-Grip Enclosure Front View" width="360">
  &nbsp;&nbsp;
  <img src="previews/preview_cutaway.png" alt="Extended-Grip Enclosure Internal Cutaway" width="360">
</p>

- **Parametric CAD source:** [`jacktrace_enclosure.scad`](jacktrace_enclosure.scad)
- **Print-ready STLs (support-free):**
  - [`stl/jacktrace_front.stl`](stl/jacktrace_front.stl) — Front bezel, drop-in screen pocket, grip grooves, engraved logo, status LED hole, lanyard loop
  - [`stl/jacktrace_lcd_clamps.stl`](stl/jacktrace_lcd_clamps.stl) — Pair of retaining bars that clamp the Waveshare 5" DSI LCD into the front shell
  - [`stl/jacktrace_back.stl`](stl/jacktrace_back.stl) — Extended-grip rear body, Pi 4 port cutouts, cooling louvers, recessed USB-C & guarded power button mounts, kickstand recess
  - [`stl/jacktrace_kickstand.stl`](stl/jacktrace_kickstand.stl) — Flush U-frame fold-out rear kickstand

| Specification | Value |
| :--- | :--- |
| **Overall Outer Size** | `173.3 × 96.0 × 63.3 mm` (`L × H × D`) |
| **Screen Pocket** | `122.2 × 78.0 × 9.5 mm` (sized for Waveshare 5" DSI Capacitive LCD) |
| **Viewing Window** | `109.6 × 66.4 mm` (`+3.25 mm` X offset, `45°` chamfered bezel lip) |
| **External Ports** | Right edge: RJ45 Ethernet + Dual USB 3.0 + Dual USB 2.0<br>Bottom-left: Recessed USB-C charging port<br>Top-left: Guarded `12 mm` recessed power button |
| **MicroSD Access** | Enclosed for dust protection (accessible by removing the 6 rear screws) |
| **Cooling** | Rear louver vents inside the kickstand frame, top exhaust slots, and an internal divider separating Pi/PoE heat from the grip bay |
| **Extras** | Molded top-left lanyard loop, fold-out rear kickstand (`~55°`), front `5 mm` status LED hole |

---

## 3. Bill of Materials (BOM)

### Core Electronics
| Qty | Component | Notes |
| :---: | :--- | :--- |
| 1 | **Raspberry Pi 4 Model B** | Required for Broadcom `BCM54213PE` hardware cable TDR |
| 1 | **Waveshare 5" DSI Capacitive LCD (`800×480`)** | `121.11 × 77.93 mm` PCB, `113 × 68 mm` rear M2.5 hole pitch |
| 1 | **150 mm 15-pin DSI FFC Ribbon Cable** | Longer than the stock `50 mm` ribbon so it can route around the PiSugar 3 Plus |
| 1 | **PiSugar 3 Plus** (`5000 mAh` LiPo UPS for Pi 4) | Bottom pogo-pin mount (`~15 mm` thick), `5 V / 3 A` output, I2C fuel gauge & RTC |
| 1 | **Waveshare PoE HAT (C)** (802.3af/at PoE+) | Isolated SMPS, onboard cooling fan, `5 V / 4 A` USB-A power output |

### Dual-Input Charging & Controls (Left Grip Bay)
| Qty | Component | Approx. Cost | Notes |
| :---: | :--- | :---: | :--- |
| 2 | **Ideal Diode Anti-Backflow Module (`3–28 V`, `10 A` / `15 A`)** | £3–£5 | MOSFET ideal diode (e.g. `LM74610` or `XL0401`, `<30 mV` drop). Must be rated down to `3 V` so it operates cleanly at `5.0 V`. |
| 1 | **USB-C Female Breakout PCB (with `5.1 kΩ` CC resistors)** | £2–£4 | Standard `~16 × 14 mm` board (e.g. Adafruit `#4090` or generic 6-pin breakout with `5.1 kΩ` CC1/CC2 pulldowns). |
| 1 | **12 mm Panel-Mount Momentary Push Button** | £2–£4 | Fits the guarded `12.2 mm` top-left recess; wires to PiSugar external button pads (or Pi `GPIO3` + `GND`). |
| 1 | **Short Right-Angle USB-A Male Pigtail (or direct `5 V` wire)** | £2 | Connects Waveshare PoE HAT (C) USB-A power-out to Ideal Diode #1 `IN+` and `GND`. |
| 1 | **Short Right-Angle USB-C Male Pigtail (or `5 V` solder pads)** | £2 | Connects combined Ideal Diode `OUT+` and `GND` to the PiSugar 3 Plus charging input. |
| 1 | **5 mm Status LED + `330 Ω` Resistor** *(optional)* | £1 | Fits the front-left `5.2 mm` hole (wire to Pi GPIO or PiSugar charging LED). |
| — | **20–22 AWG Silicone Wire + Heat Shrink** | £3 | Use `20 AWG` for all `5 V` power paths (up to `3 A`); `26–28 AWG` for button/I2C signals. |

### Optional PoE Power-Sensing Bay (Reserved Space)
The left grip bay includes a `41 × 78 × 54 mm` cavity with `10× M2.5` mounting standoffs reserved for optional PoE telemetry hardware (note: JackTrace software does not require these boards):

- **Simple Option — Secondary-Side `5 V` PoE Sensing (~£4):**
  - 1× **INA219** I2C breakout wired in series on the **isolated `5 V` output** of the PoE HAT (C) (before Ideal Diode #1).
  - Safely detects whether active PoE power is present and measures voltage/current on the already-isolated `5 V` side without touching `48 V`.
- **Advanced Option — True Raw `48 V` PoE Line Voltage (~£20, requires strict isolation):**
  - 1× **Adafruit INA228** (`85 V`, 20-bit I2C power monitor) on the PoE HAT's rectified primary `48 V` bus
  - 1× **Adafruit ISO1540** I2C galvanic isolator (`2.5 kVrms` isolation)
  - 1× **B0503S-1W** isolated `5 V → 3.3 V` DC-DC module (powers the isolated primary side of the `ISO1540` + `INA228`)

### Fasteners & Padding
| Qty | Fastener | Purpose |
| :---: | :--- | :--- |
| 6 | **M3 × 55 mm Socket Head Cap Screws (SHCS)** | Closes back shell into the 6 self-tapping front bosses (`2.7 mm` bore; set `use_heatset_inserts = true` in OpenSCAD for M3 brass inserts) |
| 4 | **M2.5 × 6 mm Screws** | Bolts the 2× LCD clamp bars into the Waveshare LCD's 4 rear threaded M2.5 holes (`113 × 68 mm`) |
| 4 | **M2.5 × 8 mm Screws** | Bolts the 2× LCD clamp bars into the 4 front-shell rim bosses |
| 4 | **M2.5 × 12 mm Female-Female Brass Standoffs** + **4× M2.5 × 25 mm Screws** | Spaces the Waveshare PoE HAT (C) above the Pi 4, then bolts the stack from outside `jacktrace_back.stl` through the 4 rear pillars |
| 2 | **M2 × 12 mm Screws** *(or two `14 mm` pieces of `1.75 mm` filament)* | Kickstand hinge pins |
| 2 | **M2 × 6 mm Screws** | Secures the USB-C breakout PCB to the internal cradle |
| 1 | **2 mm Adhesive EVA Foam Pad (`65 × 50 mm`)** | Cushions between the back of the LCD PCB and the flat PiSugar LiPo battery |

---

## 4. Wiring & Bench-Test Checklist

1. **External USB-C Breakout → Ideal Diode #2:**
   - `USB-C VBUS (+5 V)` → `Ideal Diode #2 IN+`
   - `USB-C GND` → Common secondary `GND` bus
   - `Ideal Diode #2 GND` → Common secondary `GND` bus
2. **Waveshare PoE HAT (C) → Ideal Diode #1:**
   - **Isolate GPIO pins `2` and `4` (`+5 V`)** on the PoE HAT (C) header so it cannot power the Pi 4 directly.
   - `PoE HAT (C) USB-A +5 V` → *(optional INA219 `VIN+ → VIN-`)* → `Ideal Diode #1 IN+`
   - `PoE HAT (C) USB-A GND` and `Ideal Diode #1 GND` → Common secondary `GND` bus
3. **Combined OR-ing Output → PiSugar 3 Plus:**
   - Tie `Ideal Diode #1 OUT+` and `Ideal Diode #2 OUT+` together → `PiSugar 3 Plus` `5 V` charging input (`20 AWG`).
   - Tie common secondary `GND` → `PiSugar 3 Plus` charging `GND` (`20 AWG`).
4. **Bench Verification BEFORE Connecting the Raspberry Pi 4:**
   - **USB-C only:** Measure `~4.97–5.05 V` at the combined output and **`0 V`** at the PoE HAT USB-A input side.
   - **PoE only (plugged into a PoE switch):** Measure `~5.0 V` at the combined output and **`0 V`** at the external USB-C port.
   - **Both USB-C and PoE connected together:** Verify a steady `~5.0 V` at the combined output, confirm both ideal diode boards stay cool, and confirm the PiSugar charging LED lights normally.

---

## 5. Theoretical Assembly Sequence

1. **Mount the Waveshare 5" DSI LCD into `jacktrace_front.stl`:**
   - Place `jacktrace_front.stl` face-down. *(Optional: apply thin `0.5 mm` foam tape around the inner bezel lip.)*
   - Drop the Waveshare 5" DSI LCD glass-first into the front pocket.
   - Lay the two **LCD clamp bars** (`jacktrace_lcd_clamps.stl`) across the top and bottom edges of the display back:
     - Drive **4× M2.5 × 6 mm** screws into the LCD's 4 rear threaded holes.
     - Drive **4× M2.5 × 8 mm** screws through the clamp ears into the 4 front-shell rim bosses.
2. **Pre-assemble the Pi 4 + PiSugar 3 Plus + PoE HAT (C) Stack:**
   - Mount the **PiSugar 3 Plus** to the underside of the Pi 4 using its included pogo-pin hardware.
   - Insert your flashed microSD card and plug one end of the **150 mm DSI ribbon** into the Pi 4's DSI port.
   - Confirm GPIO pins `2` and `4` are isolated on the **Waveshare PoE HAT (C)**, install `4× M2.5 × 12 mm` standoffs on the Pi 4, and seat the PoE HAT onto the 4-pin PoE header.
   - Apply the `2 mm` EVA foam pad to the back of the PiSugar LiPo battery.
3. **Install Left-Grip Electronics in `jacktrace_back.stl`:**
   - Mount the USB-C breakout PCB (`2× M2 × 6 mm`), `12 mm` momentary power button, and both Ideal Diode boards onto the left-grip standoffs.
   - Complete the power wiring and run the **Bench Verification** checks in Section 4 before connecting the Pi stack.
4. **Mount the Pi Stack into `jacktrace_back.stl`:**
   - Seat the Pi 4 stack into `jacktrace_back.stl` so the RJ45 and USB-A ports align with the right-edge cutouts.
   - Fasten **4× M2.5 × 25 mm** screws from the outside of the back shell through the 4 countersunk tubes into the PoE HAT's brass standoffs.
5. **Connect the DSI Ribbon, Close the Shell & Fit the Kickstand:**
   - Plug the free end of the `150 mm` DSI ribbon into the Waveshare 5" DSI LCD, routing slack through the internal divider notch.
   - Mate `jacktrace_front.stl` and `jacktrace_back.stl` and fasten with **6× M3 × 55 mm** screws.
   - Drop `jacktrace_kickstand.stl` into the rear U-channel and push two `14 mm` lengths of `1.75 mm` filament (or `2× M2 × 12 mm` screws) through the hinge bores.

---

## 6. 3D Printing & Slicing Guide

All four STL files are pre-oriented flat on `Z = 0` for **support-free** FDM printing:

| Part | Orientation | Supports | Notes |
| :--- | :--- | :---: | :--- |
| `jacktrace_front.stl` | Screen face down (`Z = 0`) | **None** | `45°` chamfers throughout; clean textured PEI finish on front bezel |
| `jacktrace_lcd_clamps.stl` | Flat on bed (`Z = 0`) | **None** | Pair of `2.3 mm` LCD retaining bars |
| `jacktrace_back.stl` | Rear outer face down (`Z = 0`) | **None** | Kickstand channels bridge cleanly; skip slicer Auto-Orient |
| `jacktrace_kickstand.stl` | Flat on bed (`Z = 0`) | **None** | Continuous layer lines along both arms |

### Recommended Slicer Settings
- **Filament:** **PETG**, **ABS**, or **ASA** *(avoid standard PLA — Pi 4 + PoE converter warmth can soften PLA above `~55 °C`)*.
- **Nozzle / Layer Height:** `0.4 mm` nozzle, `0.20 mm` layer height.
- **Walls / Infill:** `3–4` perimeters (`1.2–1.6 mm`), `20–25%` gyroid infill, `4–5` top/bottom layers.
- **Minimum Bed Size:** `180 × 100 mm`.

### Re-exporting Custom Tweaks from OpenSCAD
Edit parameters at the top of [`jacktrace_enclosure.scad`](jacktrace_enclosure.scad) (such as `use_heatset_inserts`, `win_w`, `pwr_btn_d`, or `led_d`), then re-export:

```bash
openscad -D 'part="front"'      -o enclosure/stl/jacktrace_front.stl      enclosure/jacktrace_enclosure.scad
openscad -D 'part="back"'       -o enclosure/stl/jacktrace_back.stl       enclosure/jacktrace_enclosure.scad
openscad -D 'part="kickstand"'  -o enclosure/stl/jacktrace_kickstand.stl  enclosure/jacktrace_enclosure.scad
openscad -D 'part="lcd_clamps"' -o enclosure/stl/jacktrace_lcd_clamps.stl enclosure/jacktrace_enclosure.scad
```

---

*Looking for the simpler, tested Raspberry Pi 4 build? See the [Minimal Field Bumper Enclosure](minimal/01_field_bumper/README.md) or the main [Hardware & Setup Guide](../docs/hardware-and-setup.md).*
