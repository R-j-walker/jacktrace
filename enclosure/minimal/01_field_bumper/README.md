# Minimal Field Bumper Enclosure (Recommended Raspberry Pi 4 Build)

This is the **recommended, tested 3D-printable enclosure** for building a handheld Raspberry Pi 4 JackTrace tester. It wraps a **Raspberry Pi 4 Model B** and a **Waveshare 5" DSI Capacitive Touchscreen** in a compact, support-free shell powered by any standard USB-C or slim magnetic (**MagSafe**) power bank — with **zero soldering** and **zero HATs** required.

<p align="center">
  <img src="previews/preview_front_iso.png" alt="Minimal Field Bumper Front View" width="350">
  &nbsp;&nbsp;
  <img src="previews/preview_back_magsafe.png" alt="Minimal Field Bumper Rear MagSafe Recess" width="350">
</p>

> Looking for the experimental internal-battery + PoE charging enclosure instead? See the [Extended-Grip PoE Build Guide](../../BUILD_GUIDE.md) *(theoretical / untested)*.

---

## Key Specs
- **Assembled Dimensions:** `137.6 × 93.0 × 38.5 mm` (`~47.5 mm` thick with a `9 mm` MagSafe power bank attached)
- **Hardware Stack:** Raspberry Pi 4B mounted directly onto the Waveshare 5" DSI LCD's built-in brass standoffs using the stock `50 mm` DSI ribbon
- **Print Bed Required:** Fits any `180 × 180 mm` printer (Prusa MINI, Bambu A1 Mini, Ender 3, etc.)
- **Supports Required:** **None** (all parts are pre-oriented flat on `Z = 0` with `45°` self-supporting overhangs)

---

## Bill of Materials (BOM)

| Qty | Item | Notes |
| :---: | :--- | :--- |
| 1 | **Raspberry Pi 4 Model B** | Low-profile aluminum heatsinks up to `14 mm` tall fit inside |
| 1 | **Waveshare 5" DSI Capacitive LCD (`800×480`)** | Includes built-in Pi standoffs, `4× M2.5` screws, and `50 mm` DSI ribbon |
| 4 | **`M2.5 × 16 mm` Socket-Head Cap Screws** | Self-taps into the front shell (`M2.5 × 14 mm` also works; set `use_heatset_inserts = true` in OpenSCAD for `M2.5 × 4 × 3.5 mm` brass inserts) |
| 1 | **Stick-on MagSafe Metal Ring** *(optional)* | Standard `54–56 mm` OD / `46 mm` ID × `0.5–0.7 mm` steel sticker (plus optional bottom anti-spin alignment pill) |
| 1 | **Slim USB-C / MagSafe Power Bank + `10–15 cm` Right-Angle USB-C Cable** | Needs stable `5 V / 3 A` output. Rear recess is sized for slim `~102 × 68 × 9 mm` magnetic banks (such as the Dbasne F91-D, Anker MagGo, or UGREEN MagSafe banks), or plug in any standard USB-C power bank |
| 1 | **Wrist Lanyard** *(optional)* | Clips through the `4.4 mm` top-left bezel loop |

---

## Files

- **Shared Minimal Core:** [`../jacktrace_minimal_core.scad`](../jacktrace_minimal_core.scad) — LCD pocket, Pi 4B cutouts, MagSafe recess, and logo geometry
- **Parametric CAD:** [`jacktrace_field_bumper.scad`](jacktrace_field_bumper.scad)
- **Print-Ready STLs (`stl/`):**
  - [`stl/field_bumper_front.stl`](stl/field_bumper_front.stl) (`132.8 × 95.8 × 14.0 mm`) — print flat on outer front bezel face
  - [`stl/field_bumper_back.stl`](stl/field_bumper_back.stl) (`130.0 × 93.0 × 26.3 mm`) — print flat on outer rear MagSafe face
  - [`stl/field_bumper_rails.stl`](stl/field_bumper_rails.stl) (`45.9 × 38.1 × 60.5 mm`) — left & right clamshell-captured side bumper rails (pre-oriented upright on flat base)

---

## Slicing Recommendations

- **Material:**
  - `front` & `back`: **PETG** (recommended for durability and heat tolerance) or **PLA+** / **ASA**
  - `rails`: **TPU 95A** (rubberized drop protection) **or** contrasting **PETG / PLA** (e.g., matte safety amber) — the clamshell-captured locking tabs require zero flex, so rigid filaments assemble cleanly without cracking
- **Layer Height:** `0.20 mm` (clean `0.6 mm` logo and `0.7 mm` MagSafe recess)
- **Perimeters / Walls:** `3` walls (`1.2 mm` minimum) for strong `M2.5` screw bite
- **Infill:** `20%` gyroid or grid
- **Supports:** **OFF** (`0` supports needed)
- **Orientation Tip:** Every STL is already flat on `Z = 0` — do **not** run slicer "Auto-Orient"

---

## 2-Minute Assembly

1. **Mount the Pi 4 to the LCD:** Connect the stock `50 mm` DSI ribbon between the Waveshare 5" DSI LCD and the Raspberry Pi 4B, then fasten the Pi onto the LCD's 4 rear brass standoffs using the 4× `M2.5` screws included with the screen. *(Flash and insert your microSD card now — it stays enclosed and protected once assembled.)*
2. **Seat into the Front Shell:** Place `field_bumper_front` face-down and drop the assembled LCD + Pi 4 straight into the front pocket (Ethernet/USB ports toward the right edge, Pi USB-C power port toward the top alcove notch).
3. **Drop in the Bumper Rails:** Set the left (scalloped) and right (port-framed) bumper rails into the recessed side saddles on `field_bumper_front` so their lower locking tabs seat into the shell seam pockets.
4. **Close & Fasten:** Lower `field_bumper_back` straight down over the Pi 4 and bumper rails, then thread **4× `M2.5 × 16 mm`** screws into the four recessed rear corners until snug (do not overtighten into plastic).
5. **Attach Power Bank:** *(Optional)* Press a standard `55 mm` stick-on steel MagSafe ring into the flush rear ring groove (and the horizontal anti-spin pill into its recess if included). Snap on a MagSafe power bank and connect a short `10–15 cm` right-angle USB-C cable into the top Pi 4 USB-C alcove — or simply plug in any `5 V / 3 A` USB-C power bank.

---

## OpenSCAD Customization Parameters

Edit the top of [`jacktrace_field_bumper.scad`](jacktrace_field_bumper.scad) or override with `-D`:

- `enable_magsafe = true` — set `false` for a plain vented back without the MagSafe groove
- `use_heatset_inserts = false` — set `true` to enlarge the 4 front bosses for `M2.5 × 4 × 3.5 mm` brass heat-set inserts
- `expose_hdmi_audio = false` — set `true` to open the top edge for micro-HDMI and `3.5 mm` audio bench access
- `bumper_clear = 0.25` — adjust if your printer runs tighter or looser tolerances on the side bumper rails

---

*Ready to install the software? Head to the [Hardware & Setup Guide](../../../docs/hardware-and-setup.md).*
