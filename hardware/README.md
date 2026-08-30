# Power and wake-up

The scale only reports weight **at the moment of weighing**: it keeps no history
and drops connections while asleep. So the bridge has to be on air exactly when
someone steps on it. Keeping the ESP32 scanning continuously is not an option —
that averages around 5 mA and would flatten a battery in days.

Hence the design: **the ESP32 is unpowered while the scale sleeps**, and comes up
together with it.

## Option A — USB power (no extra hardware)

The ESP32 is plugged into a charger or a PC and loops through connect → login →
wait. Nothing to build, but it draws power continuously. Good for development,
and good for anyone with a socket near the scale.

Because it is **always logged in, it can never miss a measurement** — this is the
configuration that was actually tested end to end.

`POWER_LATCH_PIN -1`, `DEEP_SLEEP_AFTER 0`.

## Option B — battery and a latching switch (recommended for standalone use)

```
   scale battery compartment
   ────────┬──────────────── scale
           │
      10 Ω shunt
           │
           ├──► nanopower comparator input (TS881 / TLV3691, ~0.2 µA)
           │    ~20 mV threshold from a 10 MΩ divider
           ▼
          GND

   comparator ──► ON pin of a latching power switch
                        │
   ESP32 battery ───────┴──► ESP32 power
                        ▲
   GPIO "HOLD" ─────────┘
```

How it works:

1. Scale asleep — microamps of draw, almost nothing across the shunt, the
   comparator stays low, the switch is open, **the ESP32 is fully unpowered**.
2. Someone steps on — draw jumps to milliamps, tens of millivolts appear across
   the shunt, the comparator fires and the switch closes.
3. The ESP32 boots and **asserts `HOLD` immediately**, keeping its own power on
   regardless of what the comparator does next.
4. Once the weight is delivered and acknowledged, the ESP32 releases `HOLD` and
   cuts its own power. Draw returns to zero.

Idle draw: ~0.2 µA for the comparator plus ~0.3 µA for the divider — about
**half a microamp**, which a Li-ion cell will out-live by self-discharge.

Set `POWER_LATCH_PIN <gpio>` and the firmware handles the rest: `powerHold()`
at boot, `powerOff()` after delivery.

### A ready-made latch

[Pololu #2808](https://www.pololu.com/product/2808) (Mini Pushbutton Power Switch
with Reverse Voltage Protection, LV) does the whole latch in one board:

* `ON` pin — a pulse above 1 V turns the power on
* `OFF` pin — a pulse above 1 V turns it off, so the device can kill its own power
* off-state draw ~0.01 µA, 2.2–16 V, up to 3 A

With it you do not even need self-hold: the latch stays closed until something
pulses `OFF`, and that something is the ESP32 when it is done.

### Why it can't be simpler

The scale draws single-digit milliamps when awake. Across a sane shunt that is
tens of millivolts, while a bipolar transistor or MOSFET needs 0.6–2 V. Some
amplification is unavoidable, and anything that amplifies consumes something.
A nanopower comparator is the compromise: it draws so little that battery
self-discharge dwarfs it.

### Trigger without opening the scale

A **ball vibration switch** (e.g. SW-18010P) is passive, draws literally nothing
at rest, and closes on the jolt of someone stepping on the scale. Wire it to the
latch's `ON` pin through a pull-up. No shunt, no soldering inside the scale, no
surface-mount work.

The trade-off is occasional false wake-ups from nearby footsteps. Those are cheap:
the ESP32 boots, finds no scale, times out and powers off — a fraction of a
milliamp-hour. Even twenty spurious wakes a day cost under a percent of a battery.

A piezo disc bonded under the platform works the same way. Do **not** put anything
under the scale's feet: those feet are the load cells, and anything in the load
path corrupts the measurement.

## Option C — deep sleep on a timer

**Does not work** with this scale; documented here as a warning. A sleeping scale
is unreachable, so waking on a schedule finds neither a connection nor data.
Verified experimentally: a weigh-in performed while the bridge was offline never
shows up, neither immediately nor on the next login.

## Timing caveat

Cold boot to logged-in is currently about 9–10 s, while the scale finishes a
measurement in 10–15 s. That margin is thin. For a battery build, trim the
startup delay and stop the BLE scan on the first match instead of scanning for a
fixed window — that brings it down to 3–4 s.

## Power budget

One weigh-in keeps the ESP32 awake ~30 s at ~80 mA average → **0.67 mAh**.
Three a day → ~2 mAh/day, ~730 mAh/year. The latch contributes ~0.01 µA.

In other words, **battery life is set by self-discharge, not by this circuit**:
a 2000 mAh cell needs charging roughly once a year.

## Buzzer

`BUZZER_PIN <gpio>`. The firmware reports with beeps:

| Signal | Meaning |
|---|---|
| 1 beep | logged in to the scale |
| 2 beeps | weight delivered, receiver acknowledged |
| 5 beeps | delivery failed |
