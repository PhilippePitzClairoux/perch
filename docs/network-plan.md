# A network of devices: plan

Status: **in progress** (see the table). Agreed: 2026-12-29.

## Goal

Several computers with perch know each other. One of them, the **main device**,
shows the alerts and incidents of all. The devices watch each other, so that
malware in the kernel (ring 0) of one of them is noticed by another.

Meant for 2 to 10 Linux computers in one network, with a main device that is
always on. The full perch needs x86_64; a Raspberry Pi can only send heartbeats.

## Steps

| | step | status |
|---|---|---|
| 1 | Joining, encrypted connection, all alerts and incidents on the main device | done |
| 2 | Heartbeats in both directions, alarms about silence and tampering on the Devices page | open |
| 3 | Signed commands from any device to any other | open |
| 4 | Incidents across devices, shared warnings | open |
| 5 | Comparing the connections of devices to find hidden ones | open |
| 6 | TPM checks, a second receiver | open |

## Decisions

- **What is sent:** alerts, responses, incidents and the state of the device,
  later also heartbeats and exposed applications. Not all events, and not the
  browsing history.
- **Joining** takes a code from `perch network invite`. It works once and for 10
  minutes. It contains the hash of the main device's key, so nobody in between
  can pose as it. Afterwards both sides accept only each other's key. Nothing
  joins by itself.
- **One open port,** on the main device, apart from the web console. The others
  connect to it.
- **Watching the main device:** every device warns by itself if the main device
  goes silent. A second device can get a copy of everything.
- **Incidents across devices** are linked by connections between them, the same
  malicious file and the same address of an attacker.
- **Warnings from other devices** (a file hash, an address) only raise alerts.
  They never kill or block anything by themselves.

## Signed commands (step 3)

Commands such as "end this process", "quarantine this file" or "change this
setting" work from any device to any **other** device.

- **Never from the device itself.** A device refuses a signed command that was
  issued on itself, however good the signature is. So malware on a computer
  cannot use this way to command the perch there. A command to all devices skips
  the one it comes from. What is done directly at a device, in its own console or
  with `sudo perch`, is no signed command and stays as it is.
- **Two signatures.** One is by the *operator key*, which is locked with a
  passphrase and belongs to no device. The other is by the key of the device on
  which the command was issued; that is how the target knows that it came from
  another one. A device that was taken over has only the second.
- **Checked by the target,** not by the main device, which only passes commands
  on: both signatures, that the issuer is a member and not the target, that the
  command is for this target, that it is not older than a few minutes and that
  it was not carried out before.
- **Who is a member** has to be signed with the operator key as well. Otherwise a
  main device that was taken over could invent a second device and issue
  commands in its name.
- **Everything is recorded** on the target and on the main device, refused
  commands too.

Tests have to show that each of these is refused: a command from the target
itself, one whose issuer was changed to another device, one for another target,
an old one, a repeated one, and one from a device that was removed.

Limits: whoever takes over a device on which the passphrase is typed can read
it. And an attacker in the kernel of the target can make perch there ignore
commands.

## What the network cannot do

- An attacker with root on a device can make it send lies or nothing. What it
  sent before is safe on the main device; silence can be noticed (step 2).
- A main device that was taken over can hide or invent what it shows. This is
  why the others watch it.
- Two devices can compare what they see of each other's traffic. A rootkit that
  sends nothing to other devices leaves nothing to compare.
