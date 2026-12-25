# The hardware organism (aureon.defender 0.7.0)

This plan comes from two research books by the House of Asher R&D team:

* **Aureon Volume III**: 500 theories, A221–A720, one per page.
* **Aureon Project 74**: 220 algorithm concepts, two design studies and a roadmap.

I read every page of both and chose the theories that a Windows PC's own hardware can serve today. I wrote a plan and a
workflow for each, built them as nine *organs*, tested them, and wired them into the 24/7 engine, the dashboard and the
installer.

The books set the rules this follows:

* Every organ only reads, and never invents a reading.
* Missing data lowers confidence instead of being filled in.
* Every proposed change goes through a synthetic paired trial before it counts. Volume III calls this the gain gate,
  and the HADES lab below runs it.

Their division names are kept:

* **Zophiel** observes.
* **Axrlen** interprets.
* **Noah** protects.
* **Shepherd** coordinates.
* **HADES** simulates.

```
              Zophiel (observe)                   Axrlen (interpret)           Noah (protect)
 firmware ─┐                                                                   ┌─ treaty approvals
 ports    ─┤   readings ──► organ state on disk ──► witness council ──► events ┤─ journal / notification
 sleep    ─┤                (baseline, history)     (fusion, gravity)          └─ dashboard: Devices › Organism
 pain     ─┤                                             │
 currents ─┘                                             ▼
                                        chronos (ordered story with gaps) ──► weather (clear / breezy / storm / fog)
                                                         ▲
                              HADES lab: synthetic B-vs-C trials, 6 windows × 100 cases, gain gate
```

## Which theories went where

| Organ | Theories it builds | Book pages |
|---|---|---|
| `firmware` | Nautilus boot chambers, Cicada firmware generations; Project 74's Nautilus labyrinth (01 Device: hardware identity, firmware integrity, OS state) | Vol III A321–A340; P74 074 |
| `treaty` | Honeybee one-touch treaty ("default to read only"), Crab approved functions, Lamprey role change, Abalone per-role approval, Sea Anemone trial grant, Barnacle/Scarab ambiguous identity, Nautilus Prime port-bound grants, Porcupinefish/Anglerfish charge-only | Vol III A261–A270; P74 165–190 |
| `nociceptor` | Artificial pain receptors, Hummingbird thermal seasons, Fire Salamander temperature rise, Canary early warning, Silverfish deterioration | P74 202, 163, 017, 178; Vol III A281–A290 |
| `currents` | Vampire Squid silent currents (counter resets, upload surges, duplicate outage alerts), Mosquito slow growth, Hummingbird hidden spikes, Stingray changed router | Vol III A341–A360; P74 122, 125, 128 |
| `dormouse` | Dormouse suspend snapshots ("rebind supported devices", "request fresh approval") | Vol III A301–A320 |
| `witness` | Meerkat three witnesses, Black Widow mathematical gravity, Hammerhead sixth sense, Wolf artificial instincts, Wolf council / rotating witnesses | P74 003, 205, 070, 212; Vol III A651–A700 |
| `chronos` | Elephant Seal clock offsets, Bloodhound earliest supported record, Cicada time machine (unsampled intervals marked), Bloodhound time fossils | P74 016, 023, 062; Vol III A541–A560 |
| `weather` | Albatross cyber weather (missing data is fog, not clear skies), Dragonfly freshness | P74 216, 018 |
| `hades` | The Volume III method: baseline B vs candidate C, 6 windows of 100 synthetic cases, gain gate, reject below −3; P74 Stag Beetle (identical conditions), Finch (unseen scenarios) | Vol III method pages; P74 034, 056 |

Some theories were left out on purpose. Each still needs a sensor, a platform or consent that a Windows PC can't give
today:

* magnetic sensing (151–160): a phone's magnetometer;
* acoustic (191–200): consented recordings;
* camera optics (141–150);
* GPS and cellular (A221–A260): phone-side, already in the Android app's radio watch;
* biometrics (A501–A520).

## 1 · firmware — Nautilus boot chambers + Cicada generations

**Theory.** The boot chain is a nautilus shell: each chamber is sealed behind the one before it.

The chambers, in order:

1. firmware type (UEFI or legacy BIOS)
2. system firmware generation (vendor, version, release date)
3. Secure Boot
4. TPM (present, enabled, activated, spec version)
5. virtualization-based security and memory integrity
6. every *capsule* firmware component Windows tracks: system firmware, Intel ME/AMD PSP, docks, Thunderbolt and
   storage controllers

A chamber that opens without a matching change before it is the warning sign.

**Workflow.** The organ reads every chamber and compares it with the approved generation, then judges each change:

* **Version went up**: *generation advanced*. A note, with the date, so you can match it to an update you installed.
* **Version went down**: *rollback*, high. A downgrade can reopen holes the newer firmware closed, and it is what
  firmware-downgrade attacks do.
* **Version can't be compared** (letters, a vendor scheme): *ambiguous generation*, medium. It is never guessed to be
  newer or older.
* **A new component**: *unknown component*, medium. **A component gone**: low.
* **Secure Boot on→off** or **TPM gone/disabled**: high. **Memory integrity running→stopped**: medium.

Boot phase timings come from Windows' Diagnostics-Performance event 100 (MainPathBootTime, BootPostBootTime). A boot
slower than the median of the last boots plus 4 MAD, and more than 1.5× the median, is a low note. Bootkits and failing
disks both slow the boot. The organ needs 5 boots before it judges.

The first run learns the baseline. **Approve** makes the current generation the new baseline, so changes you made
yourself stop showing.

## 2 · treaty — a separate agreement for every port and role

**Theory (Honeybee one-touch treaty).** A device that touches the PC gets a treaty that says what it may be. The
roles are storage, keyboard, pointer, network, camera, audio, serial, smart card, biometric and debug. Anything outside
the treaty is a breach, even from a device you trust.

**Identity (Barnacle, Scarab, Nautilus Prime).**

* A USB device with a real serial number gets a *strong* identity: `VID:PID:serial`.
* A device without one (Windows writes an `&` into its instance id) gets a *weak* identity: `VID:PID@port`.
* A weak identity's grant stays on its port. The same model on another port only gets "probably the same device,
  can't prove it", and two identical accessories stay **ambiguous**, never merged.
* The same serial under a different VID:PID is a clone sign, medium.

**Workflow.**

1. The first run learns everything that is plugged in.
2. A new device starts as *observed*. Its roles are recorded and nothing is trusted yet.
3. **Lamprey**: a known device reports a role it never had (a drive that is now also a keyboard). High, because
   BadUSB-style devices re-enumerate exactly like that.
4. **Charge-only (Porcupinefish, Anglerfish)**: something whose name says charger, power bank or cable, but that offers
   data roles. High, with the advice to use a data blocker or a charge-only port.
5. **Abalone**: you approve each role on its own. Approving display or audio does not approve storage.
6. **Sea Anemone**: a *trial* grant expires after the minutes you pick. Then the device is observed again, and the end
   is journaled.
7. Revoke is always allowed. Approve only works for a device that is plugged in now, so nothing can pre-approve a
   device that isn't there. The inbox the dashboard writes to is user-writable, so this rule matters.

## 3 · nociceptor — artificial pain receptors

**Theory.** Overheating, corruption and exhaustion are different kinds of pain and need different urgency. A brief CPU
spike must rank below storage errors that keep coming.

**Receptors and where their readings come from:**

* **structural**: disk bad blocks (disk 7), paging errors (disk 51), I/O retries (disk 153), NTFS corruption
  (Ntfs 55/98)
* **electrical**: unexpected power loss (Kernel-Power 41), hardware errors (WHEA-Logger 18/19/46/47)
* **thermal**: ACPI thermal zones and psutil sensors, only when they report
* **exhaustion**: battery wear below 60% of design, disk under 5% free

**Arithmetic (no learned model):**

```
urgency = weight[receptor] × severity × persistence × (1 + log10(count))
persistence = active_samples / samples, over the last 12 checks (a one-off counts once)
```

The weights are structural 1.0, electrical 0.9, thermal 0.6 and exhaustion 0.5: data loss outranks heat.

**Fire Salamander.** The organ fits a least-squares slope (°C per minute) over the last 6 temperature readings and
forecasts 5 minutes ahead. A forecast above the critical line (95 °C for CPU zones) is high pain before it happens.

The result is a priority queue, each entry with what to do (back up now, check cooling, check the power supply). The
organ never infers a temperature from load.

## 4 · currents — silent currents on every adapter

**Theory (Vampire Squid).** A network adapter's byte counters are an ocean current: steady, with tides. The organ
watches four patterns:

* **Counter reset**: a counter went backwards (driver restart, sleep, adapter reset). Info. That minute gives no
  negative delta, so a reset can never look like a surge.
* **Upload surge**: outbound per minute above max(median + 6 MAD, 5 × median, 20 MB) of the last 2 hours, and more than
  3× the inbound. It has to hold for 3 minutes in a row, so short spikes don't count. It raises **one** alert per surge:
  the duplicate-outage-alerts failure in Volume III.
* **Mosquito**: the daily outbound total has been above 125% of the 7-day median on each of the last 3 days and is
  50 MB or more. Low: something that syncs a little more every day.
* **Hummingbird**: the busiest minute next to the average, so short spikes the average hides stay visible.

**Stingray (changed router).** For each network, the organ remembers the gateway's hardware (MAC) address:

* the MAC changes once: medium, the router was replaced or something is answering in its place;
* the MAC flips back and forth: high, the shape of ARP spoofing.

## 5 · dormouse — what changed while the PC slept

**Theory.** During suspend nobody is watching. On waking, compare the device set before and after and *request fresh
approval* for anything new.

**Workflow.** The organ snapshots the present devices on every 3-second tick. A gap of more than 90 s between two ticks
means the PC slept (or the engine was frozen). Then:

* a device that appeared during the gap: medium;
* a new device with a keyboard or network role: high, and its treaty is set back to observed;
* a device that disappeared: info.

Ordinary plugs while the PC is awake are left to the device timeline, so nothing is reported twice.

## 6 · witness — the council behind every hardware alarm

**Meerkat (three witnesses).** A sensitive decision needs independent, *fresh* witnesses: 1, 2 or 3 by sensitivity.
This is Black Widow's mathematical gravity: the more sensitive, the more evidence. Two witnesses from the same source
count once, and an expired witness counts as none, so the request pauses and says which witness is missing.

**Hammerhead (weak signals).** Events about the same subject are fused with noisy-OR:

```
p = 1 − Π(1 − pᵢ)
```

Only distinct sources inside a 10-minute window count. Three weak signs together become one strong incident. The same
three signs spread over a day stay three weak ones.

**Wolf (instincts).** A reflex runs without the network or AI only if it is reversible, has a time limit and is
journaled. The engine's existing reflexes (locking on a new keyboard, blocking a capture) keep that contract.

## 7 · chronos — the ordered story

The organ merges organ events into one timeline:

* **Elephant Seal**: each source carries a clock uncertainty. Two events closer than their combined uncertainty are
  marked *order ambiguous* instead of being given a false order.
* **Cicada**: if a source has a gap longer than 3× its interval, the gap is an *unsampled* span on the timeline.
* **Bloodhound**: for any subject, the story starts at the earliest supported record. If the source was unsampled just
  before it, the report says "earlier records may be missing" instead of naming a first cause.

## 8 · weather — one glance

Each domain gets a forecast: firmware, ports, sleep, pain and currents.

* **clear**: fresh data, nothing found
* **breezy**: low findings
* **rain**: medium
* **storm**: high
* **fog**: the organ's data is older than its expected interval or missing

Fog is never shown as clear skies.

## 9 · HADES — the synthetic lab

For each organ the lab has three parts:

* a seeded generator of labelled synthetic cases;
* a naive **baseline B**: a fixed threshold, any-change, alert-on-everything;
* the organ's algorithm as **candidate C**.

Following Volume III:

```
6 windows × 100 cases, metric = balanced accuracy (percentage points)
gain_w = C_w − B_w;  accept ⇔ mean(gain) ≥ 5 and min(gain) ≥ −3;  any window with no positives → retest
```

The lab runs in the test suite and from `aureon.defender organs --lab`. The dashboard shows the last result. The cases
are synthetic: a pass means the algorithm does what it was designed for on those cases. It is **not** a real-world
detection rate, and the page says so.

## Where it runs

* **engine** (SYSTEM, 24/7):
  * `organs_fast` every 3 s: dormouse and treaty
  * `organs` every 60 s: currents and thermal
  * `organs_deep` every 30 min: event logs for pain, and Stingray
  * `firmware` every 6 h
* **state**: `ProgramData\aureon.defender\organs\*.json`. The summary is in `status.json` as `organs`.
* **dashboard**: Devices › Organism shows the weather, the pain queue, boot chambers, port treaties (approve role /
  30-minute trial / revoke), currents, sleep audits, the timeline and the lab.
* **CLI**: `aureon.defender organs`, `--lab`, `--json`.
* **setting**: "hardware organism" (on by default), in Settings › Protection.
